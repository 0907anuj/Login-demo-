const express = require('express');
const mongoose = require('mongoose');
const dotenv = require('dotenv');
const path = require('path');
const cors = require('cors');

dotenv.config();

const authRoutes = require('./routes/auth');
const { protect } = require('./middleware/auth');

const app = express();

// Middleware
app.use(express.json());
app.use(cors());

// Serve static files from 'public' folder (CSS, JS, images, etc.)
app.use(express.static(path.join(__dirname, 'public')));

// --- FRONTEND ROUTES ---
app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'login.html'));
});

app.get('/register', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'register.html'));
});

app.get('/forgot', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'forgot.html'));
});

app.get('/reset', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'reset.html'));
});

// Connect to MongoDB
mongoose
  .connect(process.env.MONGO_URI, { useNewUrlParser: true, useUnifiedTopology: true })
  .then(() => console.log('MongoDB connected'))
  .catch((err) => {
    console.error('MongoDB connection error:', err.message);
    process.exit(1);
  });

// Auth routes
app.use('/api/auth', authRoutes);

// Example protected route
app.get('/api/protected', protect, (req, res) => {
  res.json({ message: `Hello ${req.user.email}! This is protected.` });
});

const { authorize } = require('./middleware/roles');

// Admin-only route
app.get('/api/admin', protect, authorize('admin'), (req, res) => {
  res.json({ message: `Welcome Admin ${req.user.email}` });
});

// User dashboard (both admin and user can access)
app.get('/api/dashboard', protect, authorize('admin', 'user'), (req, res) => {
  res.json({ message: `Welcome ${req.user.email}! Your role is ${req.user.role}` });
});


const PORT = process.env.PORT || 5000;
app.listen(PORT, () => console.log(`Server running on http://localhost:${PORT}`));

