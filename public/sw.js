// Service Worker para Aplicación Instalable y Notificaciones Push del Peluquero
self.addEventListener('install', (event) => {
  self.skipWaiting();
});

self.addEventListener('activate', (event) => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener('push', (event) => {
  let data = {};
  if (event.data) {
    try {
      data = event.data.json();
    } catch (e) {
      data = { title: '💈 Nueva petición de cita por aprobar', body: event.data.text() };
    }
  }

  const title = data.title || '💈 Nueva petición de cita por aprobar';
  const options = {
    body: data.body || 'Un amigo ha solicitado una cita en tu peluquería.',
    icon: '/icon-192.png',
    badge: '/badge-96.png',
    vibrate: [250, 100, 250, 100, 250],
    tag: data.tag || 'cita-peluqueria',
    renotify: true,
    requireInteraction: true,
    data: {
      url: data.url || '/#admin',
      appointmentId: data.appointmentId || null
    },
    actions: [
      { action: 'open_admin', title: '📅 Revisar y Aprobar' }
    ]
  };

  event.waitUntil(
    Promise.all([
      self.registration.showNotification(title, options),
      self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then((clientList) => {
        for (const client of clientList) {
          client.postMessage({ type: 'PUSH_RECEIVED', payload: data });
        }
      })
    ])
  );
});

self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  const targetUrl = (event.notification.data && event.notification.data.url) || '/#admin';

  event.waitUntil(
    self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then((clientList) => {
      for (const client of clientList) {
        if ('focus' in client) {
          client.postMessage({ type: 'OPEN_ADMIN_TAB' });
          return client.focus();
        }
      }
      if (self.clients.openWindow) {
        return self.clients.openWindow(targetUrl);
      }
    })
  );
});
