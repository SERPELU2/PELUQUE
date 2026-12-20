// ========================================================
// MÓDULO DE BASE DE DATOS TURSO (SQLite en la Nube Persistente)
// Con respaldo automático a SQLite local si no hay conexión
// ========================================================
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');

// Credenciales de Turso: SOLO desde variables de entorno (nunca incrustadas en el código)
const HAS_ENV_TURSO = Boolean(process.env.TURSO_DATABASE_URL && process.env.TURSO_AUTH_TOKEN);
const TURSO_URL = process.env.TURSO_DATABASE_URL || '';
const TURSO_TOKEN = process.env.TURSO_AUTH_TOKEN || '';

// Hashing seguro de contraseñas con scrypt + sal aleatoria de 16 bytes
function hashPassword(plainPassword) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(String(plainPassword), salt, 64).toString('hex');
  return `scrypt$${salt}$${derived}`;
}

function verifyPasswordHash(inputPassword, storedValue) {
  if (typeof inputPassword !== 'string' || typeof storedValue !== 'string') return false;
  if (storedValue.startsWith('scrypt$')) {
    const parts = storedValue.split('$');
    if (parts.length !== 3) return false;
    const [, salt, expectedHex] = parts;
    const derived = crypto.scryptSync(inputPassword, salt, 64);
    const expected = Buffer.from(expectedHex, 'hex');
    if (derived.length !== expected.length) return false;
    return crypto.timingSafeEqual(derived, expected);
  }
  // Compatibilidad temporal para contraseñas antiguas aún sin migrar
  const h1 = crypto.createHash('sha256').update(inputPassword).digest();
  const h2 = crypto.createHash('sha256').update(storedValue).digest();
  return crypto.timingSafeEqual(h1, h2);
}

// Normalizar URL a HTTPS
function getTursoEndpoint(rawUrl) {
  let u = rawUrl.trim();
  if (u.startsWith('libsql://')) {
    u = 'https://' + u.slice('libsql://'.length);
  } else if (!u.startsWith('http://') && !u.startsWith('https://')) {
    u = 'https://' + u;
  }
  return u.replace(/\/+$/, '') + '/v2/pipeline';
}

const PIPELINE_URL = TURSO_URL ? getTursoEndpoint(TURSO_URL) : '';

let useLocalFallback = false;
let localDb = null;

// Conversión de tipos JavaScript a formato Hrana / libSQL v2
function toHranaArg(v) {
  if (v === null || v === undefined) return { type: 'null' };
  if (typeof v === 'number') {
    if (Number.isInteger(v)) return { type: 'integer', value: String(v) };
    return { type: 'float', value: v };
  }
  if (typeof v === 'boolean') return { type: 'integer', value: v ? '1' : '0' };
  return { type: 'text', value: String(v) };
}

// Conversión de tipos Hrana a valores nativos de JavaScript
function fromHranaVal(valObj) {
  if (!valObj || valObj.type === 'null') return null;
  if (valObj.type === 'integer') return Number(valObj.value);
  if (valObj.type === 'float') return Number(valObj.value);
  return valObj.value;
}

// Ejecutar consulta individual contra Turso
async function executeTurso(sql, args = []) {
  if (!PIPELINE_URL || !TURSO_TOKEN) {
    throw new Error('Variables de entorno TURSO_DATABASE_URL / TURSO_AUTH_TOKEN no configuradas');
  }
  const hranaArgs = args.map(toHranaArg);
  const res = await fetch(PIPELINE_URL, {
    method: 'POST',
    headers: {
      'Authorization': 'Bearer ' + TURSO_TOKEN,
      'Content-Type': 'application/json'
    },
    body: JSON.stringify({
      requests: [
        { type: 'execute', stmt: { sql, args: hranaArgs } },
        { type: 'close' }
      ]
    })
  });

  if (!res.ok) {
    const errText = await res.text();
    throw new Error(`Error en Turso (${res.status}): ${errText}`);
  }

  const data = await res.json();
  const first = data.results && data.results[0];
  if (!first) {
    throw new Error('Respuesta vacía de Turso');
  }

  if (first.type === 'error') {
    throw new Error(first.error.message);
  }

  const result = first.response.result;
  const colNames = (result.cols || []).map(c => c.name);
  const rows = (result.rows || []).map(rowArr => {
    const obj = {};
    rowArr.forEach((cell, idx) => {
      obj[colNames[idx]] = fromHranaVal(cell);
    });
    return obj;
  });

  return {
    rows,
    rowsAffected: result.affected_row_count || 0,
    lastInsertRowid: result.last_insert_rowid ? Number(result.last_insert_rowid) : null
  };
}

// Ejecutar lote de sentencias en una sola petición HTTP (transacciones)
async function batchTurso(statements) {
  if (!PIPELINE_URL || !TURSO_TOKEN) {
    throw new Error('Variables de entorno TURSO_DATABASE_URL / TURSO_AUTH_TOKEN no configuradas');
  }
  const requests = statements.map(item => {
    const sql = typeof item === 'string' ? item : item.sql;
    const args = (item.args || []).map(toHranaArg);
    return { type: 'execute', stmt: { sql, args } };
  });
  requests.push({ type: 'close' });

  const res = await fetch(PIPELINE_URL, {
    method: 'POST',
    headers: {
      'Authorization': 'Bearer ' + TURSO_TOKEN,
      'Content-Type': 'application/json'
    },
    body: JSON.stringify({ requests })
  });

  if (!res.ok) {
    const errText = await res.text();
    throw new Error(`Error en Turso batch (${res.status}): ${errText}`);
  }

  const data = await res.json();
  for (const r of data.results) {
    if (r.type === 'error') {
      throw new Error('Error en sentencia batch: ' + r.error.message);
    }
  }
  return true;
}

// Cache en memoria para configuraciones (0ms de latencia para lecturas rápidas)
const configCache = new Map();

// API Unificada de Base de Datos
const db = {
  get isTurso() {
    return !useLocalFallback;
  },

  async all(sql, args = []) {
    if (useLocalFallback) {
      return localDb.prepare(sql).all(...args);
    }
    const res = await executeTurso(sql, args);
    return res.rows;
  },

  async get(sql, args = []) {
    if (useLocalFallback) {
      return localDb.prepare(sql).get(...args) || null;
    }
    const res = await executeTurso(sql, args);
    return res.rows[0] || null;
  },

  async run(sql, args = []) {
    if (useLocalFallback) {
      const info = localDb.prepare(sql).run(...args);
      return {
        lastInsertRowid: info.lastInsertRowid ? Number(info.lastInsertRowid) : null,
        changes: info.changes || 0
      };
    }
    const res = await executeTurso(sql, args);
    return {
      lastInsertRowid: res.lastInsertRowid,
      changes: res.rowsAffected
    };
  },

  async exec(sql) {
    if (useLocalFallback) {
      return localDb.exec(sql);
    }
    return await executeTurso(sql);
  },

  async batch(statements) {
    if (useLocalFallback) {
      localDb.exec('BEGIN TRANSACTION');
      try {
        for (const item of statements) {
          const sql = typeof item === 'string' ? item : item.sql;
          const args = item.args || [];
          localDb.prepare(sql).run(...args);
        }
        localDb.exec('COMMIT');
        return true;
      } catch (e) {
        localDb.exec('ROLLBACK');
        throw e;
      }
    }
    return await batchTurso(statements);
  }
};

// Lectura síncrona ultrarrápida de configuración desde la caché en memoria
function getConfig(key) {
  return configCache.get(key) || null;
}

// Escritura de configuración y actualización de caché
async function setConfig(key, value) {
  configCache.set(key, String(value));
  await db.run(`
    INSERT INTO config (key, value) VALUES (?, ?)
    ON CONFLICT(key) DO UPDATE SET value = excluded.value
  `, [key, String(value)]);
}

// Normalización de servicios
function getServicesNormalized() {
  const rawStr = getConfig('services') || '[]';
  let raw = [];
  try {
    raw = JSON.parse(rawStr);
  } catch(e) {
    raw = [];
  }
  const defaultSlot = parseInt(getConfig('slot_duration_minutes') || '45', 10);
  return raw.map(s => {
    if (typeof s === 'string') {
      return { name: s, duration: defaultSlot };
    }
    return { name: s.name, duration: parseInt(s.duration || defaultSlot, 10) };
  });
}

function initLocalDatabase() {
  const localDbPath = path.join(__dirname, 'peluqueria.db');
  localDb = new DatabaseSync(localDbPath);

  localDb.exec(`
    CREATE TABLE IF NOT EXISTS config (
      key TEXT PRIMARY KEY,
      value TEXT
    );
    CREATE TABLE IF NOT EXISTS appointments (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      date TEXT NOT NULL,
      time TEXT NOT NULL,
      client_name TEXT NOT NULL,
      client_phone TEXT NOT NULL,
      service TEXT NOT NULL,
      status TEXT NOT NULL CHECK(status IN ('pending', 'confirmed', 'cancelled')),
      duration INTEGER DEFAULT 45,
      notes TEXT DEFAULT '',
      created_at TEXT DEFAULT CURRENT_TIMESTAMP,
      updated_at TEXT DEFAULT CURRENT_TIMESTAMP
    );
    CREATE INDEX IF NOT EXISTS idx_appointments_date_time ON appointments(date, time, status);
    CREATE TABLE IF NOT EXISTS friend_cards (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      client_name TEXT NOT NULL,
      client_phone TEXT DEFAULT '',
      notes TEXT DEFAULT '',
      updated_at TEXT DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS blocked_days (
      date TEXT PRIMARY KEY,
      reason TEXT DEFAULT ''
    );
    CREATE TABLE IF NOT EXISTS push_subscriptions (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      endpoint TEXT UNIQUE NOT NULL,
      p256dh TEXT NOT NULL,
      auth TEXT NOT NULL,
      device_label TEXT DEFAULT '',
      created_at TEXT DEFAULT CURRENT_TIMESTAMP,
      updated_at TEXT DEFAULT CURRENT_TIMESTAMP
    );
  `);

  try { localDb.exec('ALTER TABLE appointments ADD COLUMN duration INTEGER DEFAULT 45'); } catch (e) {}
  try { localDb.exec('ALTER TABLE appointments ADD COLUMN notes TEXT DEFAULT ""'); } catch (e) {}
  try { localDb.exec('ALTER TABLE friend_cards ADD COLUMN client_phone TEXT DEFAULT ""'); } catch (e) {}
  try { localDb.exec('CREATE INDEX IF NOT EXISTS idx_friend_cards_phone ON friend_cards(client_phone)'); } catch (e) {}

  // Llenar teléfonos de amigos desde sus citas anteriores
  try {
    localDb.exec(`
      UPDATE friend_cards 
      SET client_phone = (
        SELECT client_phone FROM appointments 
        WHERE appointments.client_name = friend_cards.client_name 
        ORDER BY date DESC LIMIT 1
      ) 
      WHERE client_phone IS NULL OR client_phone = '';
    `);
  } catch (e) {}

  const rows = localDb.prepare('SELECT key, value FROM config').all();
  for (const r of rows) {
    configCache.set(r.key, r.value);
  }
}

async function ensureHashedAdminPassword() {
  const current = getConfig('admin_password');
  if (!current) {
    const initialPass = process.env.ADMIN_INITIAL_PASSWORD || 'pelu1234';
    await setConfig('admin_password', hashPassword(initialPass));
    return;
  }
  if (!current.startsWith('scrypt$')) {
    await setConfig('admin_password', hashPassword(current));
    console.log('🔐 Contraseña de administrador migrada a formato cifrado scrypt.');
  }
}

async function ensureVapidKeys() {
  const pub = process.env.VAPID_PUBLIC_KEY || getConfig('vapid_public_key');
  const priv = process.env.VAPID_PRIVATE_KEY || getConfig('vapid_private_key');
  if (pub && priv) {
    if (!getConfig('vapid_public_key')) await setConfig('vapid_public_key', pub);
    if (!getConfig('vapid_private_key')) await setConfig('vapid_private_key', priv);
    return;
  }

  try {
    const webpush = require('web-push');
    const keys = webpush.generateVAPIDKeys();
    await setConfig('vapid_public_key', keys.publicKey);
    await setConfig('vapid_private_key', keys.privateKey);
    console.log('🔐 Claves VAPID de notificaciones Push generadas y guardadas.');
  } catch (e) {
    console.warn('⚠️ No se pudieron generar claves VAPID:', e.message);
  }
}

// Inicialización de esquema y carga de caché
async function initDatabase() {
  if (!HAS_ENV_TURSO) {
    console.warn('⚠️ Turso no está configurado (faltan TURSO_DATABASE_URL y/o TURSO_AUTH_TOKEN como variables de entorno).');
    console.warn('🔄 Activando modo de respaldo SQLite local (peluqueria.db)...');
    useLocalFallback = true;
    initLocalDatabase();
    await ensureHashedAdminPassword();
    await ensureVapidKeys();
    console.log(`✅ Base de datos local lista. (${configCache.size} parámetros en caché)`);
    return;
  }

  console.log('📡 Conectando a base de datos persistente Turso en:', TURSO_URL);

  let tursoAvailable = false;
  try {
    // Probar conexión rápida con timeout
    const testRes = await executeTurso('SELECT 1 as test');
    if (testRes && testRes.rows && testRes.rows.length > 0) {
      tursoAvailable = true;
    }
  } catch (err) {
    console.warn('⚠️ No se pudo conectar directamente con Turso en la nube:', err.message);
    console.warn('🔄 Activando modo de respaldo SQLite local (peluqueria.db)...');
    useLocalFallback = true;
    initLocalDatabase();
    await ensureHashedAdminPassword();
    await ensureVapidKeys();
    console.log(`✅ Base de datos local lista. (${configCache.size} parámetros en caché)`);
    return;
  }

  // 1. Crear tablas si no existen en Turso
  await db.exec(`
    CREATE TABLE IF NOT EXISTS config (
      key TEXT PRIMARY KEY,
      value TEXT
    )
  `);

  await db.exec(`
    CREATE TABLE IF NOT EXISTS appointments (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      date TEXT NOT NULL,
      time TEXT NOT NULL,
      client_name TEXT NOT NULL,
      client_phone TEXT NOT NULL,
      service TEXT NOT NULL,
      status TEXT NOT NULL CHECK(status IN ('pending', 'confirmed', 'cancelled')),
      duration INTEGER DEFAULT 45,
      notes TEXT DEFAULT '',
      created_at TEXT DEFAULT CURRENT_TIMESTAMP,
      updated_at TEXT DEFAULT CURRENT_TIMESTAMP
    )
  `);

  await db.exec(`
    CREATE INDEX IF NOT EXISTS idx_appointments_date_time ON appointments(date, time, status)
  `);

  await db.exec(`
    CREATE TABLE IF NOT EXISTS friend_cards (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      client_name TEXT NOT NULL,
      client_phone TEXT DEFAULT '',
      notes TEXT DEFAULT '',
      updated_at TEXT DEFAULT CURRENT_TIMESTAMP
    )
  `);

  try { await db.exec('ALTER TABLE friend_cards ADD COLUMN client_phone TEXT DEFAULT ""'); } catch (e) {}
  try { await db.exec('CREATE INDEX IF NOT EXISTS idx_friend_cards_phone ON friend_cards(client_phone)'); } catch (e) {}

  // Llenar teléfonos de amigos desde sus citas si no los tienen
  try {
    await db.run(`
      UPDATE friend_cards 
      SET client_phone = (
        SELECT client_phone FROM appointments 
        WHERE appointments.client_name = friend_cards.client_name 
        ORDER BY date DESC LIMIT 1
      ) 
      WHERE client_phone IS NULL OR client_phone = ''
    `);
  } catch (e) {}

  await db.exec(`
    CREATE TABLE IF NOT EXISTS blocked_days (
      date TEXT PRIMARY KEY,
      reason TEXT DEFAULT ''
    )
  `);

  await db.exec(`
    CREATE TABLE IF NOT EXISTS push_subscriptions (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      endpoint TEXT UNIQUE NOT NULL,
      p256dh TEXT NOT NULL,
      auth TEXT NOT NULL,
      device_label TEXT DEFAULT '',
      created_at TEXT DEFAULT CURRENT_TIMESTAMP,
      updated_at TEXT DEFAULT CURRENT_TIMESTAMP
    )
  `);

  // 2. Cargar configuraciones en memoria o insertar valores por defecto
  const rows = await db.all('SELECT key, value FROM config');
  if (rows.length === 0) {
    console.log('Sembrando configuración inicial en Turso...');
    const defaults = [
      ['admin_password', hashPassword(process.env.ADMIN_INITIAL_PASSWORD || 'pelu1234')],
      ['peluquero_name', 'Estudio de Peluquería'],
      ['peluquero_phone', '34600000000'],
      ['slot_duration_minutes', '45'],
      ['morning_start', '09:30'],
      ['morning_end', '13:30'],
      ['afternoon_start', '16:00'],
      ['afternoon_end', '20:30'],
      ['working_days', JSON.stringify([1, 2, 3, 4, 5, 6])],
      ['services', JSON.stringify([
        { name: 'Corte de pelo', duration: 45 },
        { name: 'Peinado y estilismo', duration: 45 },
        { name: 'Corte + Peinado', duration: 45 },
        { name: 'Tinte / Coloración', duration: 45 },
        { name: 'Mechas / Balayage', duration: 45 },
        { name: 'Tratamiento de hidratación', duration: 45 },
        { name: 'Arreglo de barba / Ritual', duration: 45 }
      ])]
    ];

    for (const [k, v] of defaults) {
      await setConfig(k, v);
    }
  } else {
    for (const r of rows) {
      configCache.set(r.key, r.value);
    }
  }

  await ensureHashedAdminPassword();
  await ensureVapidKeys();

  console.log(`✅ Base de datos Turso lista y conectada. (${configCache.size} parámetros en caché)`);
}

module.exports = {
  db,
  initDatabase,
  getConfig,
  setConfig,
  getServicesNormalized,
  configCache,
  hashPassword,
  verifyPasswordHash
};
