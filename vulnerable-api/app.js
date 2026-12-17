// app.js - Microservicio deliberadamente vulnerable
const express = require('express');
const app = express();
app.use(express.json());

// Datos simulados: usuarios y roles
const users = [
  { id: 1, name: 'Alice', role: 'user', email: 'alice@example.com', secret: 'alice-secret' },
  { id: 2, name: 'Bob', role: 'user', email: 'bob@example.com', secret: 'bob-secret' },
  { id: 3, name: 'Admin', role: 'admin', email: 'admin@example.com', secret: 'admin-secret' }
];

// API2: Broken Authentication
// Vulnerabilidad: tokens estáticos, predecibles, sin verificación de firma ni expiración
const validTokens = {
  'user-token': { userId: 1, role: 'user' },
  'admin-token': { userId: 3, role: 'admin' }
};

function authenticate(req, res, next) {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Falta el token' });
  }
  const token = authHeader.split(' ')[1];
  // Vulnerabilidad: solo compara cadenas, no valida JWT, no verifica expiración
  if (!validTokens[token]) {
    return res.status(401).json({ error: 'Token inválido' });
  }
  req.user = validTokens[token];
  next();
}

//  API1: Broken Object Level Authorization (BOLA) 
// Vulnerabilidad: cualquier usuario autenticado puede acceder a cualquier objeto user por ID

app.get('/api/users/:id', authenticate, (req, res) => {
  const user = users.find(u => u.id === parseInt(req.params.id));
  if (!user) return res.status(404).json({ error: 'Usuario no encontrado' });
  // Sin verificación: ¿req.user.userId === user.id?
  // Sin verificación: ¿req.user.role === 'admin'?
  res.json(user);
});

app.put('/api/users/:id', authenticate, (req, res) => {
  const user = users.find(u => u.id === parseInt(req.params.id));
  if (!user) return res.status(404).json({ error: 'Usuario no encontrado' });
  // Vulnerabilidad: usuario común puede modificar datos de otros
  Object.assign(user, req.body);
  res.json(user);
});

//  API5: Broken Function Level Authorization (BFLA) 
// Vulnerabilidad: ruta administrativa solo requiere autenticación, sin verificación de rol
app.get('/api/admin/users', authenticate, (req, res) => {
  // Sin verificación: ¿req.user.role === 'admin'?
  // Usuario común con user-token puede acceder a todos los datos de usuarios
  res.json(users);
});

app.delete('/api/admin/users/:id', authenticate, (req, res) => {
  const idx = users.findIndex(u => u.id === parseInt(req.params.id));
  if (idx === -1) return res.status(404).json({ error: 'Usuario no encontrado' });
  // Sin verificación de rol: usuario común puede eliminar usuarios
  users.splice(idx, 1);
  res.status(204).send();
});

//  Ruta para verificar que el microservicio está activo
app.get('/health', (req, res) => res.json({ status: 'ok' }));

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`API vulnerable ejecutándose en el puerto ${PORT}`));