const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const webpush = require('web-push');

// Módulo de Base de Datos Turso (Persistencia permanente en la nube)
const { db, initDatabase, getConfig, setConfig, getServicesNormalized, hashPassword, verifyPasswordHash, configCache } = require('./db_turso.js');

const PORT = process.env.PORT || 3000;
const PUBLIC_DIR = path.resolve(__dirname, 'public');

// Utilidad segura para decodificar componentes de URL sin provocar URIError (HTTP 500)
function safeDecodeParam(str) {
  try {
    return decodeURIComponent(str);
  } catch (e) {
    return null;
  }
}

// Validación anti-SSRF para endpoints de notificaciones Push
function isValidPushEndpoint(rawUrl) {
  try {
    const parsed = new URL(String(rawUrl));
    if (parsed.protocol !== 'https:') return false;
    const host = parsed.hostname.toLowerCase();
    // Bloquear localhost, loopback, redes privadas e IPs literales internas
    if (
      host === 'localhost' ||
      host.endsWith('.local') ||
      host.endsWith('.internal') ||
      /^\d{1,3}(\.\d{1,3}){3}$/.test(host) ||
      host.includes(':')
    ) {
      return false;
    }
    return host.length >= 4 && host.includes('.');
  } catch (e) {
    return false;
  }
}

// Configuración de Web Push (Notificaciones Push en segundo plano para el móvil del peluquero)
function getConfiguredWebPush() {
  const publicKey = getConfig('vapid_public_key');
  const privateKey = getConfig('vapid_private_key');
  if (!publicKey || !privateKey) return null;
  webpush.setVapidDetails(
    process.env.VAPID_SUBJECT || 'mailto:contacto@peluqueria-citas.com',
    publicKey,
    privateKey
  );
  return { publicKey };
}

async function sendAdminPushNotification(payload) {
  const configured = getConfiguredWebPush();
  if (!configured) return { sent: 0, total: 0 };

  const subs = await db.all('SELECT id, endpoint, p256dh, auth FROM push_subscriptions');
  if (!subs || subs.length === 0) return { sent: 0, total: 0 };

  const jsonPayload = JSON.stringify(payload);
  let sent = 0;

  await Promise.allSettled(subs.map(async (sub) => {
    const pushSub = {
      endpoint: sub.endpoint,
      keys: { p256dh: sub.p256dh, auth: sub.auth }
    };
    try {
      await webpush.sendNotification(pushSub, jsonPayload, { TTL: 86400, urgency: 'high' });
      sent++;
    } catch (err) {
      if (err.statusCode === 404 || err.statusCode === 410) {
        // Suscripción caducada o eliminada en el móvil -> limpiar automáticamente
        await db.run('DELETE FROM push_subscriptions WHERE id = ?', [sub.id]).catch(() => {});
      } else {
        console.warn('Error enviando Web Push a dispositivo:', err.statusCode || err.message);
      }
    }
  }));

  return { sent, total: subs.length };
}

// ========================================================
// SISTEMA DE SEGURIDAD DEFENSIVA Y PROTECCIÓN
// ========================================================

// 1. Control de sesiones con expiración (24 horas) y límite máximo
const adminSessions = new Map(); // token -> { expiresAt: number }
const MAX_ADMIN_SESSIONS = 50;

function createAdminSession() {
  if (adminSessions.size >= MAX_ADMIN_SESSIONS) {
    const now = Date.now();
    for (const [t, s] of adminSessions.entries()) {
      if (now > s.expiresAt) adminSessions.delete(t);
    }
    if (adminSessions.size >= MAX_ADMIN_SESSIONS) {
      const oldestKey = adminSessions.keys().next().value;
      if (oldestKey) adminSessions.delete(oldestKey);
    }
  }
  const token = crypto.randomBytes(32).toString('hex');
  const expiresAt = Date.now() + 24 * 60 * 60 * 1000; // 24h
  adminSessions.set(token, { expiresAt });
  return token;
}

function getBearerToken(req) {
  const authHeader = req.headers['authorization'];
  if (!authHeader || !/^Bearer\s+/i.test(authHeader)) return '';
  return authHeader.replace(/^Bearer\s+/i, '').trim();
}

function isValidAdminToken(token) {
  if (!token || typeof token !== 'string') return false;
  const session = adminSessions.get(token);
  if (!session) return false;
  if (Date.now() > session.expiresAt) {
    adminSessions.delete(token);
    return false;
  }
  return true;
}

function checkAdminAuth(req) {
  const token = getBearerToken(req);
  return isValidAdminToken(token);
}

// Limpieza periódica de sesiones y rate-limits caducados
setInterval(() => {
  const now = Date.now();
  for (const [token, session] of adminSessions.entries()) {
    if (now > session.expiresAt) {
      adminSessions.delete(token);
    }
  }
  for (const map of Object.values(rateLimits)) {
    for (const [ip, rec] of map.entries()) {
      if (now > rec.resetAt && now > rec.blockedUntil) {
        map.delete(ip);
      }
    }
  }
}, 15 * 60 * 1000);

// 2. Comparación segura de contraseñas con scrypt + timingSafeEqual
function verifyPasswordSafe(inputPassword, storedPassword) {
  return verifyPasswordHash(inputPassword, storedPassword);
}

// 3. Limitador de tasa (Rate Limiting) contra ataques de fuerza bruta y DoS
const rateLimits = {
  loginAttempts: new Map(), // ip -> { count: number, blockedUntil: number }
  bookingAttempts: new Map() // ip -> { count: number, resetAt: number }
};

function checkRateLimit(ip, type, maxAttempts, windowMs, blockDurationMs) {
  const map = rateLimits[type];
  const now = Date.now();
  // Tope defensivo contra ataques con rotación masiva de IPs
  if (map.size > 5000 && !map.has(ip)) {
    for (const [k, v] of map.entries()) {
      if (now > v.resetAt && now > v.blockedUntil) map.delete(k);
    }
    if (map.size > 5000) map.clear();
  }

  const record = map.get(ip) || { count: 0, resetAt: now + windowMs, blockedUntil: 0 };

  if (record.blockedUntil > now) {
    const remainingSecs = Math.ceil((record.blockedUntil - now) / 1000);
    return { allowed: false, error: `Demasiados intentos. Espera ${remainingSecs} segundos.` };
  }

  if (now > record.resetAt) {
    record.count = 0;
    record.resetAt = now + windowMs;
  }

  record.count++;
  if (record.count > maxAttempts) {
    record.blockedUntil = now + (blockDurationMs || windowMs);
    map.set(ip, record);
    return { allowed: false, error: 'Has superado el límite de intentos. Bloqueo temporal activado por seguridad.' };
  }

  map.set(ip, record);
  return { allowed: true };
}

function getClientIp(req) {
  // En proxies como Render/Cloudflare, usar la última IP agregada por el proxy fiable antes que el primer header editable
  const xff = req.headers['x-forwarded-for'];
  if (typeof xff === 'string' && xff.trim()) {
    const parts = xff.split(',').map(p => p.trim()).filter(Boolean);
    if (parts.length > 0) {
      return parts[parts.length - 1];
    }
  }
  return req.socket.remoteAddress || '127.0.0.1';
}

// 4. Clientes suscritos a Server-Sent Events (SSE) con separación Público / Admin
const sseClients = new Set();
const MAX_SSE_CLIENTS = 150;

function broadcastEvent(eventType, payload, adminOnly = false) {
  const dataString = `event: ${eventType}\ndata: ${JSON.stringify(payload)}\n\n`;
  for (const client of sseClients) {
    if (adminOnly && !client.isAdmin) continue;
    try {
      client.res.write(dataString);
    } catch (err) {
      sseClients.delete(client);
    }
  }
}

// 5. Utilidad para parsear JSON con límite de tamaño para evitar desbordamiento
function parseJsonBody(req) {
  return new Promise((resolve, reject) => {
    let body = '';
    req.on('data', chunk => {
      body += chunk;
      if (body.length > 5e5) { // Límite estricto 500KB
        req.destroy();
        reject(new Error('Payload demasiado grande'));
      }
    });
    req.on('end', () => {
      try {
        resolve(body ? JSON.parse(body) : {});
      } catch (err) {
        reject(new Error('JSON malformado'));
      }
    });
    req.on('error', reject);
  });
}

// Obtener la fecha de hoy en zona horaria de España (Europe/Madrid)
function getTodaySpain() {
  try {
    return new Intl.DateTimeFormat('en-CA', { timeZone: 'Europe/Madrid' }).format(new Date());
  } catch (e) {
    return new Date().toISOString().slice(0, 10);
  }
}

// Generador de franjas horarias con duración y bloqueo del mismo día
async function generateSlots(dateStr, clientTodayStr) {
  const blocked = await db.get('SELECT reason FROM blocked_days WHERE date = ?', [dateStr]);
  if (blocked) {
    return { isDayBlocked: true, reason: blocked.reason || 'Día cerrado por descanso', slots: [] };
  }

  const [year, month, day] = dateStr.split('-').map(Number);
  const dateObj = new Date(year, month - 1, day);
  const dayOfWeek = dateObj.getDay();
  
  const workingDays = JSON.parse(getConfig('working_days') || '[1,2,3,4,5,6]');
  if (!workingDays.includes(dayOfWeek)) {
    return { isDayBlocked: true, reason: 'Día no laborable', slots: [] };
  }

  const slotMinutes = parseInt(getConfig('slot_duration_minutes') || '45', 10);
  const morningStart = getConfig('morning_start') || '09:30';
  const morningEnd = getConfig('morning_end') || '13:30';
  const afternoonStart = getConfig('afternoon_start') || '16:00';
  const afternoonEnd = getConfig('afternoon_end') || '20:30';

  function timeToMinutes(t) {
    const [h, m] = t.split(':').map(Number);
    return h * 60 + m;
  }

  function minutesToTime(m) {
    const h = Math.floor(m / 60).toString().padStart(2, '0');
    const min = (m % 60).toString().padStart(2, '0');
    return `${h}:${min}`;
  }

  const slots = [];

  const mStart = timeToMinutes(morningStart);
  const mEnd = timeToMinutes(morningEnd);
  for (let t = mStart; t + slotMinutes <= mEnd; t += slotMinutes) {
    slots.push({ time: minutesToTime(t), period: 'mañana', startMinutes: t });
  }

  const aStart = timeToMinutes(afternoonStart);
  const aEnd = timeToMinutes(afternoonEnd);
  for (let t = aStart; t + slotMinutes <= aEnd; t += slotMinutes) {
    slots.push({ time: minutesToTime(t), period: 'tarde', startMinutes: t });
  }

  // 1. REGLA DEL MISMO DÍA:
  // Comprobar tanto la fecha en España (Europe/Madrid) como la fecha enviada por el navegador del cliente
  const todaySpain = getTodaySpain();
  const isPastOrToday = dateStr <= todaySpain || (Boolean(clientTodayStr) && dateStr <= clientTodayStr);

  // Consultar citas activas para esta fecha con su duración en Turso
  const appointments = await db.all(`
    SELECT time, status, duration FROM appointments 
    WHERE date = ? AND status IN ('pending', 'confirmed')
  `, [dateStr]);

  // Mapear minutos ocupados según la duración de cada cita
  const occupiedMinutesMap = new Map();
  for (const app of appointments) {
    const startM = timeToMinutes(app.time);
    const dur = parseInt(app.duration || slotMinutes, 10);
    for (let m = startM; m < startM + dur; m += 1) {
      const existing = occupiedMinutesMap.get(m);
      if (existing !== 'confirmed') {
        occupiedMinutesMap.set(m, app.status);
      }
    }
  }

  const resultSlots = slots.map(s => {
    // Si es hoy o pasado, salen todas como ocupadas/reservadas
    if (isPastOrToday) {
      return {
        time: s.time,
        period: s.period,
        status: 'confirmed'
      };
    }

    // Verificar si algún minuto de esta franja está ocupado por una cita
    let slotStatus = 'available';
    for (let m = s.startMinutes; m < s.startMinutes + slotMinutes; m += 1) {
      if (occupiedMinutesMap.has(m)) {
        const st = occupiedMinutesMap.get(m);
        if (st === 'confirmed') {
          slotStatus = 'confirmed';
          break;
        } else if (st === 'pending') {
          slotStatus = 'pending';
        }
      }
    }

    return {
      time: s.time,
      period: s.period,
      status: slotStatus
    };
  });

  return { 
    isDayBlocked: false, 
    isTodayClosed: isPastOrToday, 
    slots: resultSlots 
  };
}

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon'
};

// Servidor HTTP con cabeceras de seguridad y persistencia Turso
const server = http.createServer(async (req, res) => {
  const urlObj = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const pathname = urlObj.pathname;
  const method = req.method;
  const clientIp = getClientIp(req);

  // Cabeceras de Seguridad Reforzadas
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  res.setHeader('X-XSS-Protection', '1; mode=block');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=()');
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data: https://api.qrserver.com; connect-src 'self'; frame-ancestors 'self'; base-uri 'self'; form-action 'self'"
  );
  if (req.headers['x-forwarded-proto'] === 'https') {
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }

  // CORS restringido al mismo origen (no permitir peticiones desde dominios ajenos)
  const origin = req.headers['origin'];
  if (origin && req.headers['host']) {
    try {
      const originHost = new URL(origin).host;
      if (originHost === req.headers['host']) {
        res.setHeader('Access-Control-Allow-Origin', origin);
        res.setHeader('Vary', 'Origin');
      }
    } catch (e) {}
  }
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS');

  if (method === 'OPTIONS') {
    res.writeHead(204);
    return res.end();
  }

  // --- API PÚBLICA ---

  // 1. Canal SSE en tiempo real (con control de conexiones y separación Público / Admin)
  if (pathname === '/api/events' && method === 'GET') {
    if (sseClients.size >= MAX_SSE_CLIENTS) {
      res.writeHead(503, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ error: 'Servidor ocupado' }));
    }

    let ipConnections = 0;
    for (const c of sseClients) {
      if (c.ip === clientIp) ipConnections++;
    }
    if (ipConnections >= 5) {
      res.writeHead(429, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ error: 'Demasiadas conexiones en tiempo real desde esta IP' }));
    }

    const tokenParam = urlObj.searchParams.get('token') || '';
    const isAdminClient = isValidAdminToken(tokenParam);

    res.writeHead(200, {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache, no-transform',
      'Connection': 'keep-alive'
    });
    res.write('event: connected\ndata: {"status":"connected"}\n\n');

    const client = { res, id: crypto.randomUUID(), ip: clientIp, isAdmin: isAdminClient };
    sseClients.add(client);

    req.on('close', () => {
      sseClients.delete(client);
    });
    return;
  }

  // 2. Consulta de franjas y disponibilidad
  if (pathname === '/api/public/calendar' && method === 'GET') {
    const date = urlObj.searchParams.get('date');
    const clientToday = urlObj.searchParams.get('today') || null;
    if (!date || !/^\d{4}-\d{2}-\d{2}$/.test(date)) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ error: 'Fecha no válida' }));
    }

    try {
      const calendarData = await generateSlots(date, clientToday);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ date, ...calendarData }));
    } catch (err) {
      console.error('Error al generar slots:', err);
      res.writeHead(500, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ error: 'Error interno del servidor al consultar el calendario' }));
    }
  }

  // 3. Info de la peluquería y servicios
  if (pathname === '/api/public/info' && method === 'GET') {
    const services = getServicesNormalized();
    const salonName = getConfig('peluquero_name') || 'Estudio de Peluquería';
    const workingDays = JSON.parse(getConfig('working_days') || '[1,2,3,4,5,6]');
    res.writeHead(200, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({ salonName, services, workingDays }));
  }

  // 4. Reservar cita (Con Rate Limiting, Bloqueo Mismo Día, Observaciones y Duración de Servicio)
  if (pathname === '/api/public/book' && method === 'POST') {
    const rateCheck = checkRateLimit(clientIp, 'bookingAttempts', 12, 60 * 60 * 1000, 30 * 60 * 1000);
    if (!rateCheck.allowed) {
      res.writeHead(429, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ error: rateCheck.error }));
    }

    try {
      const body = await parseJsonBody(req);
      let { date, time, client_name, client_phone, service, notes, clientToday } = body;

      if (!date || !time || !client_name || !client_phone || !service) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ error: 'Faltan datos obligatorios' }));
      }

      // Regla: No permitir reservas para el mismo día ni días pasados
      const todaySpain = getTodaySpain();
      const isBlocked = date <= todaySpain || (Boolean(clientToday) && date <= clientToday);
      if (isBlocked) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ 
          error: 'No se permiten reservas para el mismo día. Por favor elige cita a partir de mañana.' 
        }));
      }

      // Validaciones estrictas de fecha y hora
      if (!/^\d{4}-\d{2}-\d{2}$/.test(date) || !/^\d{2}:\d{2}$/.test(time)) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ error: 'Formato de fecha u hora no válido' }));
      }

      const [bookH, bookM] = time.split(':').map(Number);
      if (bookH < 0 || bookH > 23 || bookM < 0 || bookM > 59) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ error: 'Hora fuera de rango válido' }));
      }

      // Sanitizar texto y eliminar caracteres de control y <> para evitar XSS
      const stripUnsafe = (v) => String(v || '').replace(/[<>]/g, '').replace(/[\u0000-\u001F\u007F]/g, ' ').trim();
      const cleanName = stripUnsafe(client_name).substring(0, 60);
      const cleanPhone = String(client_phone).replace(/\D/g, '').substring(0, 15);
      const cleanService = stripUnsafe(service).substring(0, 60);
      const cleanNotes = notes ? stripUnsafe(notes).substring(0, 256) : '';

      if (cleanName.length < 2) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ error: 'El nombre debe tener al menos 2 caracteres' }));
      }

      if (cleanPhone.length < 8) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ error: 'Número de teléfono no válido' }));
      }

      // Obtener duración del servicio seleccionado y verificar que el servicio existe
      const allServices = getServicesNormalized();
      const srvObj = allServices.find(s => s.name === cleanService);
      if (allServices.length > 0 && !srvObj) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ error: 'El servicio seleccionado no está disponible' }));
      }
      const slotMinutes = parseInt(getConfig('slot_duration_minutes') || '45', 10);
      const duration = srvObj ? srvObj.duration : slotMinutes;

      const bookStart = bookH * 60 + bookM;
      const bookEnd = bookStart + duration;

      // Comprobar solapamiento de horario con cualquier cita existente en la fecha
      const activeApps = await db.all(`
        SELECT time, duration FROM appointments 
        WHERE date = ? AND status IN ('pending', 'confirmed')
      `, [date]);

      for (const app of activeApps) {
        const [appH, appM] = app.time.split(':').map(Number);
        const appStart = appH * 60 + appM;
        const appEnd = appStart + parseInt(app.duration || slotMinutes, 10);

        if (Math.max(bookStart, appStart) < Math.min(bookEnd, appEnd)) {
          res.writeHead(409, { 'Content-Type': 'application/json' });
          return res.end(JSON.stringify({ 
            error: 'Este horario o parte del tiempo requerido ya está reservado. Por favor elige otro horario libre.' 
          }));
        }
      }

      const info = await db.run(`
        INSERT INTO appointments (date, time, client_name, client_phone, service, status, duration, notes, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, 'pending', ?, ?, datetime('now'), datetime('now'))
      `, [date, time, cleanName, cleanPhone, cleanService, duration, cleanNotes]);

      // Ficha de amigo inteligente acumulada por teléfono (evita duplicados)
      let existingFriend = null;
      if (cleanPhone) {
        existingFriend = await db.get('SELECT id FROM friend_cards WHERE client_phone = ?', [cleanPhone]);
      }
      if (!existingFriend && cleanName) {
        existingFriend = await db.get('SELECT id FROM friend_cards WHERE client_name = ?', [cleanName]);
      }

      if (existingFriend) {
        await db.run(`
          UPDATE friend_cards 
          SET client_name = ?, client_phone = ?, updated_at = datetime('now') 
          WHERE id = ?
        `, [cleanName, cleanPhone, existingFriend.id]);
      } else {
        await db.run(`
          INSERT INTO friend_cards (client_name, client_phone, notes, updated_at)
          VALUES (?, ?, '', datetime('now'))
        `, [cleanName, cleanPhone]);
      }

      // Notificar al canal público SOLO estado anónimo (sin datos personales PII)
      broadcastEvent('slot_update', { 
        date, 
        time, 
        status: 'pending',
        duration
      });

      // Notificar datos completos ÚNICAMENTE a clientes SSE autenticados como administrador
      broadcastEvent('admin_new_booking', {
        appointmentId: info.lastInsertRowid,
        date,
        time,
        status: 'pending',
        duration,
        client_name: cleanName,
        service: cleanService
      }, true);

      // Enviar Notificación Push en segundo plano a los móviles del peluquero vinculados
      const notesSnippet = cleanNotes ? ` ("${cleanNotes.slice(0, 60)}")` : '';
      sendAdminPushNotification({
        title: '💈 Nueva petición de cita por aprobar',
        body: `${cleanName} solicita ${cleanService} el ${date} a las ${time} h.${notesSnippet}`,
        appointmentId: info.lastInsertRowid,
        date,
        time,
        client_name: cleanName,
        service: cleanService,
        url: '/#admin',
        tag: `cita-peluqueria-${info.lastInsertRowid}`
      }).catch(err => console.warn('Push dispatch error:', err.message));

      res.writeHead(201, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({
        success: true,
        message: '¡Reserva recibida! Tu cita queda pendiente de confirmación.',
        appointmentId: info.lastInsertRowid
      }));
    } catch (err) {
      console.error('Error al reservar:', err);
      res.writeHead(500, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ error: 'Error interno del servidor al procesar la reserva' }));
    }
  }

  // --- API PRIVADA DEL PELUQUERO ---

  // 5. Iniciar sesión con Rate Limiting y Timing-Safe Compare
  if (pathname === '/api/admin/login' && method === 'POST') {
    const rateCheck = checkRateLimit(clientIp, 'loginAttempts', 5, 15 * 60 * 1000, 15 * 60 * 1000);
    if (!rateCheck.allowed) {
      res.writeHead(429, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ error: rateCheck.error }));
    }

    try {
      const { password } = await parseJsonBody(req);
      const actualPassword = getConfig('admin_password');

      if (!password || !actualPassword || !verifyPasswordSafe(String(password), actualPassword)) {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ error: 'Contraseña incorrecta' }));
      }

      // Si la contraseña aún estaba sin hashear, actualizarla a scrypt
      if (!actualPassword.startsWith('scrypt$')) {
        await setConfig('admin_password', hashPassword(String(password)));
      }

      rateLimits.loginAttempts.delete(clientIp);

      const token = createAdminSession();
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ success: true, token }));
    } catch (err) {
      res.writeHead(500, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ error: 'Error al iniciar sesión' }));
    }
  }

  // Middleware de Autenticación de Admin
  if (pathname.startsWith('/api/admin/')) {
    if (!checkAdminAuth(req)) {
      res.writeHead(401, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ error: 'Acceso no autorizado o sesión caducada' }));
    }
  }

  // 5B. Cerrar sesión e invalidar token en el servidor
  if (pathname === '/api/admin/logout' && method === 'POST') {
    const token = getBearerToken(req);
    if (token) adminSessions.delete(token);
    res.writeHead(200, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({ success: true }));
  }

  // 6. Listado de citas de admin: Solo se muestran las de hoy y futuras, ocultándose siempre las pasadas
  if (pathname === '/api/admin/appointments' && method === 'GET') {
    const date = urlObj.searchParams.get('date');
    const filter = urlObj.searchParams.get('filter');
    const todaySpain = getTodaySpain();

    let query;
    let params = [];

    if (date && /^\d{4}-\d{2}-\d{2}$/.test(date)) {
      // Si se solicita una fecha pasada, ocultar devolviendo lista vacía
      if (date < todaySpain) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ appointments: [], todaySpain }));
      }
      query = "SELECT * FROM appointments WHERE date = ? AND status = 'pending' ORDER BY time ASC";
      params = [date];
    } else if (filter === 'active_future') {
      // Opción para consultar también confirmadas de hoy y futuras (nunca pasadas)
      query = "SELECT * FROM appointments WHERE status IN ('pending', 'confirmed') AND date >= ? ORDER BY date ASC, time ASC";
      params = [todaySpain];
    } else {
      // Por defecto ('pending_future'): solo las pendientes en el día de hoy y futuras, ocultando pasadas
      query = "SELECT * FROM appointments WHERE status = 'pending' AND date >= ? ORDER BY date ASC, time ASC";
      params = [todaySpain];
    }

    try {
      const appointments = await db.all(query, params);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ appointments, todaySpain }));
    } catch (err) {
      console.error('Error al obtener citas:', err);
      res.writeHead(500, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ error: 'Error al obtener citas' }));
    }
  }

  // 7. Modificar estado de cita
  if (pathname.startsWith('/api/admin/appointments/') && pathname.endsWith('/status') && method === 'POST') {
    try {
      const parts = pathname.split('/');
      const id = parseInt(parts[parts.length - 2], 10);
      const { status } = await parseJsonBody(req);

      if (!['confirmed', 'cancelled'].includes(status)) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ error: 'Estado no válido' }));
      }

      const app = await db.get('SELECT * FROM appointments WHERE id = ?', [id]);
      if (!app) {
        res.writeHead(404, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ error: 'Cita no encontrada' }));
      }

      await db.run(`
        UPDATE appointments 
        SET status = ?, updated_at = datetime('now') 
        WHERE id = ?
      `, [status, id]);

      const slotNewStatus = status === 'confirmed' ? 'confirmed' : 'available';

      broadcastEvent('slot_update', {
        date: app.date,
        time: app.time,
        status: slotNewStatus
      });

      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ 
        success: true, 
        appointment: { ...app, status },
        slotStatus: slotNewStatus
      }));
    } catch (err) {
      console.error('Error al actualizar cita:', err);
      res.writeHead(500, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ error: 'Error al actualizar cita' }));
    }
  }

  // 8. GESTIÓN DE SERVICIOS CON DURACIÓN PERSONALIZADA
  if (pathname === '/api/admin/services' && method === 'GET') {
    const services = getServicesNormalized();
    res.writeHead(200, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({ services }));
  }

  if (pathname === '/api/admin/services' && method === 'POST') {
    try {
      const { name, duration } = await parseJsonBody(req);
      const cleanName = String(name || '').trim().replace(/[<>]/g, '').substring(0, 60);
      const slotMinutes = parseInt(getConfig('slot_duration_minutes') || '45', 10);
      const cleanDuration = Math.max(15, parseInt(duration || slotMinutes, 10));

      if (cleanName.length < 2) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ error: 'El nombre del servicio debe tener al menos 2 letras' }));
      }

      let services = getServicesNormalized();
      if (services.some(s => s.name.toLowerCase() === cleanName.toLowerCase())) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ error: 'Este servicio ya existe' }));
      }

      services.push({ name: cleanName, duration: cleanDuration });
      await setConfig('services', JSON.stringify(services));

      broadcastEvent('services_updated', { services });

      res.writeHead(201, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ success: true, services }));
    } catch (err) {
      console.error('Error al agregar servicio:', err);
      res.writeHead(500, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ error: 'Error al agregar servicio' }));
    }
  }

  // Modificar o Eliminar servicio por índice con duración
  if (pathname.startsWith('/api/admin/services/') && (method === 'PUT' || method === 'DELETE')) {
    try {
      const index = parseInt(pathname.replace('/api/admin/services/', ''), 10);
      let services = getServicesNormalized();

      if (isNaN(index) || index < 0 || index >= services.length) {
        res.writeHead(404, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ error: 'Servicio no encontrado' }));
      }

      if (method === 'DELETE') {
        services.splice(index, 1);
      } else if (method === 'PUT') {
        const { name, duration } = await parseJsonBody(req);
        const cleanName = String(name || '').trim().replace(/[<>]/g, '').substring(0, 60);
        const slotMinutes = parseInt(getConfig('slot_duration_minutes') || '45', 10);
        const cleanDuration = Math.max(15, parseInt(duration || services[index].duration || slotMinutes, 10));

        if (cleanName.length < 2) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          return res.end(JSON.stringify({ error: 'Nombre no válido' }));
        }
        services[index] = { name: cleanName, duration: cleanDuration };
      }

      await setConfig('services', JSON.stringify(services));
      broadcastEvent('services_updated', { services });

      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ success: true, services }));
    } catch (err) {
      console.error('Error al modificar servicios:', err);
      res.writeHead(500, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ error: 'Error al modificar servicios' }));
    }
  }

  // 9. Configuración de horarios y contraseña (nunca devolver admin_password)
  if (pathname === '/api/admin/settings' && method === 'GET') {
    const settings = {
      has_password: Boolean(getConfig('admin_password')),
      peluquero_name: getConfig('peluquero_name'),
      peluquero_phone: getConfig('peluquero_phone'),
      slot_duration_minutes: parseInt(getConfig('slot_duration_minutes') || '45', 10),
      morning_start: getConfig('morning_start'),
      morning_end: getConfig('morning_end'),
      afternoon_start: getConfig('afternoon_start'),
      afternoon_end: getConfig('afternoon_end'),
      working_days: JSON.parse(getConfig('working_days') || '[1,2,3,4,5,6]'),
      services: JSON.parse(getConfig('services') || '[]')
    };

    res.writeHead(200, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify(settings));
  }

  if (pathname === '/api/admin/settings' && method === 'POST') {
    try {
      const data = await parseJsonBody(req);
      let passwordChanged = false;

      if (data.admin_password !== undefined && String(data.admin_password).trim().length > 0) {
        const cleanPass = String(data.admin_password).trim();
        if (cleanPass.length < 4 || cleanPass.length > 128) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          return res.end(JSON.stringify({ error: 'La contraseña debe tener entre 4 y 128 caracteres' }));
        }
        await setConfig('admin_password', hashPassword(cleanPass));
        passwordChanged = true;
      }
      if (data.peluquero_name) await setConfig('peluquero_name', String(data.peluquero_name).trim().replace(/[<>]/g, '').substring(0, 80));
      if (data.peluquero_phone) await setConfig('peluquero_phone', String(data.peluquero_phone).replace(/\D/g, '').substring(0, 15));
      if (data.slot_duration_minutes) {
        const dur = parseInt(data.slot_duration_minutes, 10);
        if (!isNaN(dur) && dur >= 15 && dur <= 240) {
          await setConfig('slot_duration_minutes', String(dur));
        }
      }
      if (data.morning_start && /^\d{2}:\d{2}$/.test(data.morning_start)) await setConfig('morning_start', data.morning_start);
      if (data.morning_end && /^\d{2}:\d{2}$/.test(data.morning_end)) await setConfig('morning_end', data.morning_end);
      if (data.afternoon_start && /^\d{2}:\d{2}$/.test(data.afternoon_start)) await setConfig('afternoon_start', data.afternoon_start);
      if (data.afternoon_end && /^\d{2}:\d{2}$/.test(data.afternoon_end)) await setConfig('afternoon_end', data.afternoon_end);
      if (Array.isArray(data.working_days)) {
        const validDays = data.working_days.map(Number).filter(n => Number.isInteger(n) && n >= 0 && n <= 6);
        await setConfig('working_days', JSON.stringify([...new Set(validDays)]));
      }

      // Si cambió la contraseña, revocar cualquier otra sesión anterior por seguridad
      if (passwordChanged) {
        const currentToken = getBearerToken(req);
        for (const t of adminSessions.keys()) {
          if (t !== currentToken) adminSessions.delete(t);
        }
      }

      broadcastEvent('settings_updated', { message: 'Configuración de horarios actualizada' });

      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ success: true, message: 'Configuración guardada correctamente' }));
    } catch (err) {
      console.error('Error al guardar configuración:', err);
      res.writeHead(500, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ error: 'Error al guardar la configuración' }));
    }
  }

  // 10. Fichas de amigos (acumuladas por teléfono y con observaciones del cliente)
  if (pathname === '/api/admin/friends' && method === 'GET') {
    try {
      const friends = await db.all(`
        SELECT 
          fc.id,
          fc.client_name,
          fc.client_phone,
          fc.notes,
          fc.updated_at,
          COUNT(a.id) as total_appointments,
          MAX(a.date) as last_date,
          (
            SELECT a2.notes 
            FROM appointments a2 
            WHERE ((a2.client_phone = fc.client_phone AND fc.client_phone != '') OR a2.client_name = fc.client_name)
              AND a2.notes IS NOT NULL AND a2.notes != ''
            ORDER BY a2.date DESC, a2.time DESC 
            LIMIT 1
          ) as last_client_observation
        FROM friend_cards fc
        LEFT JOIN appointments a ON ((a.client_phone = fc.client_phone AND fc.client_phone != '') OR a.client_name = fc.client_name)
        GROUP BY fc.id
        ORDER BY last_date DESC, fc.client_name ASC
      `);

      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ friends }));
    } catch (err) {
      console.error('Error al listar amigos:', err);
      res.writeHead(500, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ error: 'Error al obtener fichas de amigos' }));
    }
  }

  // Detalle de ficha: historial de citas acumuladas por teléfono y última observación
  if (pathname.startsWith('/api/admin/friends/') && !pathname.endsWith('/notes') && method === 'GET') {
    const rawParam = pathname.replace('/api/admin/friends/', '');
    const clientParam = safeDecodeParam(rawParam);
    if (clientParam === null) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ error: 'Parámetro de URL no válido' }));
    }

    try {
      let friend = null;
      if (/^\d+$/.test(clientParam)) {
        friend = await db.get('SELECT * FROM friend_cards WHERE id = ?', [parseInt(clientParam, 10)]);
      }
      if (!friend) {
        friend = await db.get('SELECT * FROM friend_cards WHERE client_name = ? OR client_phone = ?', [clientParam, clientParam]);
      }

      if (!friend) {
        res.writeHead(404, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ error: 'Ficha de amigo no encontrada' }));
      }

      // Historial acumulado por teléfono para evitar duplicados
      const history = await db.all(`
        SELECT id, date, time, service, status, duration, notes, client_name, client_phone, created_at 
        FROM appointments 
        WHERE (client_phone = ? AND client_phone != '') OR (client_name = ?)
        ORDER BY date DESC, time DESC
      `, [friend.client_phone || '', friend.client_name]);

      const latestObservation = history.find(h => h.notes && h.notes.trim())?.notes || '';

      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({
        id: friend.id,
        client_name: friend.client_name,
        client_phone: friend.client_phone || '',
        notes: friend.notes || '',
        latestObservation,
        history
      }));
    } catch (err) {
      console.error('Error al consultar historial de amigo:', err);
      res.writeHead(500, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ error: 'Error al consultar historial de amigo' }));
    }
  }

  // Guardar notas técnicas del peluquero
  if (pathname.startsWith('/api/admin/friends/') && pathname.endsWith('/notes') && method === 'POST') {
    try {
      const parts = pathname.split('/');
      const rawParam = parts[parts.length - 2];
      const clientParam = safeDecodeParam(rawParam);
      if (clientParam === null) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ error: 'Parámetro de URL no válido' }));
      }
      const { notes } = await parseJsonBody(req);
      const cleanNotes = String(notes || '').replace(/[<>]/g, '').substring(0, 3000);

      if (/^\d+$/.test(clientParam)) {
        await db.run(`UPDATE friend_cards SET notes = ?, updated_at = datetime('now') WHERE id = ?`, [cleanNotes, parseInt(clientParam, 10)]);
      } else {
        await db.run(`UPDATE friend_cards SET notes = ?, updated_at = datetime('now') WHERE client_name = ? OR client_phone = ?`, [cleanNotes, clientParam, clientParam]);
      }

      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ success: true, message: 'Ficha actualizada' }));
    } catch (err) {
      console.error('Error al guardar notas de amigo:', err);
      res.writeHead(500, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ error: 'Error al guardar ficha' }));
    }
  }

  // Eliminar ficha de amigo
  if (pathname.startsWith('/api/admin/friends/') && method === 'DELETE') {
    try {
      const parts = pathname.split('/');
      const rawParam = parts[parts.length - 1];
      const clientParam = safeDecodeParam(rawParam);
      if (clientParam === null) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ error: 'Parámetro de URL no válido' }));
      }

      if (/^\d+$/.test(clientParam)) {
        await db.run('DELETE FROM friend_cards WHERE id = ?', [parseInt(clientParam, 10)]);
      } else {
        await db.run('DELETE FROM friend_cards WHERE client_name = ? OR client_phone = ?', [clientParam, clientParam]);
      }

      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ success: true, message: 'Ficha eliminada correctamente' }));
    } catch (err) {
      console.error('Error al eliminar ficha de amigo:', err);
      res.writeHead(500, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ error: 'Error al eliminar ficha' }));
    }
  }

  // 10B. NOTIFICACIONES WEB PUSH PRIVADAS DEL PELUQUERO
  if (pathname === '/api/admin/push/vapid-public-key' && method === 'GET') {
    const publicKey = getConfig('vapid_public_key');
    if (!publicKey) {
      res.writeHead(500, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ error: 'Clave VAPID no disponible' }));
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({ publicKey }));
  }

  if (pathname === '/api/admin/push/status' && method === 'GET') {
    try {
      const endpoint = urlObj.searchParams.get('endpoint') || '';
      const rows = await db.all('SELECT id, endpoint, device_label, updated_at FROM push_subscriptions ORDER BY updated_at DESC');
      const isCurrentSubscribed = endpoint ? rows.some(r => r.endpoint === endpoint) : false;
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({
        count: rows.length,
        isCurrentSubscribed,
        devices: rows.map(r => ({ id: r.id, label: r.device_label || 'Móvil Peluquero', updated_at: r.updated_at }))
      }));
    } catch (err) {
      res.writeHead(500, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ error: 'Error al consultar suscripciones' }));
    }
  }

  if (pathname === '/api/admin/push/subscribe' && method === 'POST') {
    try {
      const body = await parseJsonBody(req);
      const sub = body && body.subscription;
      const deviceLabel = String(body && body.deviceLabel ? body.deviceLabel : 'Móvil Peluquero').replace(/[<>]/g, '').substring(0, 80);

      if (!sub || !sub.endpoint || !sub.keys || !sub.keys.p256dh || !sub.keys.auth || !isValidPushEndpoint(sub.endpoint)) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ error: 'Suscripción push inválida o endpoint no permitido' }));
      }

      await db.run(`
        INSERT INTO push_subscriptions (endpoint, p256dh, auth, device_label, created_at, updated_at)
        VALUES (?, ?, ?, ?, datetime('now'), datetime('now'))
        ON CONFLICT(endpoint) DO UPDATE SET 
          p256dh = excluded.p256dh,
          auth = excluded.auth,
          device_label = excluded.device_label,
          updated_at = datetime('now')
      `, [String(sub.endpoint), String(sub.keys.p256dh), String(sub.keys.auth), deviceLabel]);

      const countRow = await db.get('SELECT COUNT(*) as total FROM push_subscriptions');
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ success: true, count: countRow ? countRow.total : 1 }));
    } catch (err) {
      console.error('Error guardando suscripción push:', err);
      res.writeHead(500, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ error: 'Error al vincular dispositivo' }));
    }
  }

  if (pathname === '/api/admin/push/unsubscribe' && method === 'POST') {
    try {
      const body = await parseJsonBody(req);
      const endpoint = body && body.endpoint ? String(body.endpoint) : '';
      if (endpoint) {
        await db.run('DELETE FROM push_subscriptions WHERE endpoint = ?', [endpoint]);
      }
      const countRow = await db.get('SELECT COUNT(*) as total FROM push_subscriptions');
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ success: true, count: countRow ? countRow.total : 0 }));
    } catch (err) {
      res.writeHead(500, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ error: 'Error al desvincular dispositivo' }));
    }
  }

  if (pathname === '/api/admin/push/test' && method === 'POST') {
    try {
      const result = await sendAdminPushNotification({
        title: '💈 Prueba de aviso de Peluquería',
        body: '¡Alertas activas! Así te avisará el móvil cuando recibas una petición de servicio.',
        url: '/#admin',
        tag: `cita-prueba-${Date.now()}`
      });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ success: true, ...result }));
    } catch (err) {
      res.writeHead(500, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ error: 'Error al enviar notificación de prueba' }));
    }
  }

  // 11. DESCARGAR COPIA DE SEGURIDAD (BACKUP JSON SEGURO - SIN SECRETOS NI CLAVES PRIVADAS)
  if (pathname === '/api/admin/backup' && method === 'GET') {
    try {
      const allConfig = await db.all('SELECT key, value FROM config');
      const safeConfig = allConfig.filter(c => !['admin_password', 'vapid_private_key', 'vapid_public_key'].includes(c.key));
      const backupData = {
        app: 'Peluqueria Antigravity',
        version: '1.0',
        exported_at: new Date().toISOString(),
        config: safeConfig,
        appointments: await db.all('SELECT * FROM appointments'),
        friend_cards: await db.all('SELECT * FROM friend_cards'),
        blocked_days: await db.all('SELECT * FROM blocked_days')
      };

      const dateStr = new Date().toISOString().slice(0, 10);
      res.writeHead(200, {
        'Content-Type': 'application/json; charset=utf-8',
        'Content-Disposition': `attachment; filename="copia_seguridad_pelu_${dateStr}.json"`
      });
      return res.end(JSON.stringify(backupData, null, 2));
    } catch (err) {
      console.error('Error al crear backup:', err);
      res.writeHead(500, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ error: 'Error al exportar copia de seguridad' }));
    }
  }

  // 12. RESTAURAR COPIA DE SEGURIDAD (IMPORTACIÓN ATÓMICA CON LISTA BLANCA)
  if (pathname === '/api/admin/restore' && method === 'POST') {
    try {
      const body = await parseJsonBody(req);
      if (!body || typeof body !== 'object' || (!body.appointments && !body.friend_cards && !body.config)) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ error: 'El archivo no tiene un formato de copia de seguridad válido' }));
      }

      const ALLOWED_CONFIG_KEYS = new Set([
        'peluquero_name',
        'peluquero_phone',
        'slot_duration_minutes',
        'morning_start',
        'morning_end',
        'afternoon_start',
        'afternoon_end',
        'working_days',
        'services'
      ]);

      const batchStatements = [];

      if (Array.isArray(body.config)) {
        for (const item of body.config) {
          if (item && ALLOWED_CONFIG_KEYS.has(item.key) && item.value !== undefined) {
            batchStatements.push({
              sql: `INSERT INTO config (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
              args: [item.key, String(item.value)]
            });
          }
        }
      }

      if (Array.isArray(body.appointments)) {
        batchStatements.push({ sql: 'DELETE FROM appointments', args: [] });
        const validStatuses = new Set(['pending', 'confirmed', 'cancelled']);
        for (const app of body.appointments) {
          if (!app || !/^\d{4}-\d{2}-\d{2}$/.test(String(app.date || '')) || !/^\d{2}:\d{2}$/.test(String(app.time || ''))) {
            continue;
          }
          const st = validStatuses.has(app.status) ? app.status : 'pending';
          batchStatements.push({
            sql: `INSERT INTO appointments (id, date, time, client_name, client_phone, service, status, duration, notes, created_at, updated_at)
                  VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
            args: [
              app.id || null,
              app.date,
              app.time,
              String(app.client_name || '').replace(/[<>]/g, '').substring(0, 60),
              String(app.client_phone || '').replace(/\D/g, '').substring(0, 15),
              String(app.service || '').replace(/[<>]/g, '').substring(0, 60),
              st,
              Math.max(15, parseInt(app.duration || 45, 10) || 45),
              String(app.notes || '').replace(/[<>]/g, '').substring(0, 256),
              app.created_at || new Date().toISOString(),
              app.updated_at || new Date().toISOString()
            ]
          });
        }
      }

      if (Array.isArray(body.friend_cards)) {
        batchStatements.push({ sql: 'DELETE FROM friend_cards', args: [] });
        for (const f of body.friend_cards) {
          if (!f || !f.client_name) continue;
          batchStatements.push({
            sql: `INSERT INTO friend_cards (id, client_name, client_phone, notes, updated_at) VALUES (?, ?, ?, ?, ?)`,
            args: [
              f.id || null,
              String(f.client_name).replace(/[<>]/g, '').substring(0, 60),
              String(f.client_phone || '').replace(/\D/g, '').substring(0, 15),
              String(f.notes || '').replace(/[<>]/g, '').substring(0, 3000),
              f.updated_at || new Date().toISOString()
            ]
          });
        }
      }

      if (Array.isArray(body.blocked_days)) {
        batchStatements.push({ sql: 'DELETE FROM blocked_days', args: [] });
        for (const b of body.blocked_days) {
          if (!b || !/^\d{4}-\d{2}-\d{2}$/.test(String(b.date || ''))) continue;
          batchStatements.push({
            sql: `INSERT INTO blocked_days (date, reason) VALUES (?, ?)`,
            args: [b.date, String(b.reason || 'Día libre').replace(/[<>]/g, '').substring(0, 120)]
          });
        }
      }

      if (batchStatements.length > 0) {
        await db.batch(batchStatements);
      }

      // Refrescar caché en memoria sin reescribir en BD
      const updatedConfig = await db.all('SELECT key, value FROM config');
      for (const row of updatedConfig) {
        configCache.set(row.key, row.value);
      }

      broadcastEvent('settings_updated', { message: 'Copia de seguridad restaurada' });

      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ 
        success: true, 
        message: 'Copia de seguridad restaurada correctamente',
        counts: {
          appointments: body.appointments ? body.appointments.length : 0,
          friends: body.friend_cards ? body.friend_cards.length : 0
        }
      }));
    } catch (err) {
      console.error('Error restaurando backup:', err);
      res.writeHead(500, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ error: 'Error al restaurar: ' + err.message }));
    }
  }

  // --- SERVIR ARCHIVOS ESTÁTICOS CON PROTECCIÓN PATH TRAVERSAL Y DOTFILES ESTRICTA ---
  if (method === 'GET') {
    const decodedPath = safeDecodeParam(pathname);
    if (
      decodedPath === null ||
      decodedPath.includes('..') ||
      decodedPath.includes('\0') ||
      decodedPath.includes('\\') ||
      decodedPath.split('/').some(seg => seg.startsWith('.'))
    ) {
      res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' });
      return res.end('Acceso denegado');
    }

    const sanitizedPath = decodedPath === '/' ? 'index.html' : decodedPath.replace(/^\/+/, '');
    const resolvedPath = path.resolve(PUBLIC_DIR, sanitizedPath);

    if (resolvedPath !== PUBLIC_DIR && !resolvedPath.startsWith(PUBLIC_DIR + path.sep)) {
      res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' });
      return res.end('Acceso denegado');
    }

    try {
      const stat = fs.statSync(resolvedPath);
      let targetFile = resolvedPath;
      if (stat.isDirectory()) {
        targetFile = path.join(resolvedPath, 'index.html');
      }

      const ext = path.extname(targetFile).toLowerCase();
      const contentType = MIME_TYPES[ext] || 'application/octet-stream';

      const content = fs.readFileSync(targetFile);
      res.writeHead(200, { 'Content-Type': contentType });
      return res.end(content);
    } catch (err) {
      const acceptHeader = req.headers['accept'] || '';
      if (acceptHeader.includes('text/html') && !path.extname(pathname)) {
        try {
          const fallback = fs.readFileSync(path.join(PUBLIC_DIR, 'index.html'));
          res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
          return res.end(fallback);
        } catch (e) {
          res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
          return res.end('Archivo no encontrado');
        }
      }

      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      return res.end('Archivo no encontrado');
    }
  }

  res.writeHead(404, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify({ error: 'Ruta no encontrada' }));
});

// Inicialización asíncrona conectando primero a Turso y levantando el servidor
(async () => {
  try {
    await initDatabase();
    server.listen(PORT, () => {
      console.log(`=======================================================`);
      console.log(`💈 Servidor Peluquería Activo en: http://localhost:${PORT}`);
      console.log(`☁️ Base de Datos Turso Conectada (Persistencia permanente)`);
      console.log(`🛡️ Rate limiting, CSP, scrypt y Sesiones 24h activas`);
      console.log(`=======================================================`);
    });
  } catch (err) {
    console.error('❌ Error fatal al iniciar la base de datos o el servidor:', err);
    process.exit(1);
  }
})();
