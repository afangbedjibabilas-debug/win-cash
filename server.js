const express = require('express');
const path = require('path');

const app = express();

app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

app.get('/api/health', (req, res) => {
  res.json({ server: 'online' });
});

app.listen(3000, '0.0.0.0', () => {
  console.log('WIN CASH demarre sur le port 3000');
});
