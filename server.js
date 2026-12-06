require('dotenv').config();
const crypto = require('crypto');
const express = require('express');
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const app = express();
app.use(express.json());
app.use(express.static('public'));

const pool = new Pool({
  host: process.env.DB_HOST,
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  database: process.env.DB_NAME,
  port: 5432,
  ssl: { rejectUnauthorized: false },
});

const makeToken = (user) =>
  jwt.sign({ id: user.id }, process.env.JWT_SECRET, { expiresIn: '7d' });

const wrap = (fn) => (req, res) =>
  fn(req, res).catch((e) => {
    console.error(e.message);
    res.status(500).json({ error: 'Server error' });
  });

function auth(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'Please log in' });
  try {
    req.userId = jwt.verify(token, process.env.JWT_SECRET).id;
    next();
  } catch (e) {
    res.status(401).json({ error: 'Session expired, please log in again' });
  }
}

async function requireMember(req, res) {
  const leagueId = parseInt(req.params.id, 10);
  if (!Number.isInteger(leagueId)) {
    res.status(400).json({ error: 'Bad league' });
    return null;
  }
  const r = await pool.query(
    'SELECT 1 FROM league_members WHERE league_id = $1 AND user_id = $2',
    [leagueId, req.userId]
  );
  if (!r.rowCount) {
    res.status(403).json({ error: 'You are not in this league' });
    return null;
  }
  return leagueId;
}

app.get('/health', async (req, res) => {
  try {
    const r = await pool.query('SELECT COUNT(*) FROM users');
    res.json({ ok: true, users: r.rows[0].count });
  } catch (e) {
    console.error(e.message);
    res.status(500).json({ ok: false });
  }
});

app.post('/signup', async (req, res) => {
  const { name, email, password } = req.body;
  if (!name || !email || !password || password.length < 8) {
    return res.status(400).json({ error: 'Name, email, and a password of 8+ characters are required' });
  }
  try {
    const hash = await bcrypt.hash(password, 10);
    const r = await pool.query(
      'INSERT INTO users (name, email, password_hash) VALUES ($1, $2, $3) RETURNING id, name, email',
      [name.trim(), email.toLowerCase(), hash]
    );
    res.status(201).json({ user: r.rows[0], token: makeToken(r.rows[0]) });
  } catch (e) {
    if (e.code === '23505') return res.status(409).json({ error: 'Email already registered' });
    console.error(e.message);
    res.status(500).json({ error: 'Server error' });
  }
});

app.post('/login', async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) return res.status(400).json({ error: 'Email and password required' });
  try {
    const r = await pool.query('SELECT * FROM users WHERE email = $1', [email.toLowerCase()]);
    const user = r.rows[0];
    if (!user || !(await bcrypt.compare(password, user.password_hash))) {
      return res.status(401).json({ error: 'Wrong email or password' });
    }
    res.json({ user: { id: user.id, name: user.name, email: user.email }, token: makeToken(user) });
  } catch (e) {
    console.error(e.message);
    res.status(500).json({ error: 'Server error' });
  }
});

// ---------- Leagues ----------
app.get('/api/leagues', auth, wrap(async (req, res) => {
  const r = await pool.query(
    `SELECT l.id, l.name, l.join_code,
            (SELECT COUNT(*)::int FROM league_members m WHERE m.league_id = l.id) AS members
     FROM leagues l
     JOIN league_members lm ON lm.league_id = l.id
     WHERE lm.user_id = $1
     ORDER BY l.created_at DESC`,
    [req.userId]
  );
  res.json(r.rows);
}));

app.post('/api/leagues', auth, wrap(async (req, res) => {
  const name = (req.body.name || '').trim();
  if (!name || name.length > 80) {
    return res.status(400).json({ error: 'League name is required (80 characters max)' });
  }
  for (let i = 0; i < 5; i++) {
    const code = crypto.randomBytes(3).toString('hex').toUpperCase();
    try {
      await pool.query(
        `WITH nl AS (
           INSERT INTO leagues (name, join_code, created_by) VALUES ($1, $2, $3) RETURNING id
         )
         INSERT INTO league_members (league_id, user_id) SELECT id, $3::int FROM nl`,
        [name, code, req.userId]
      );
      const r = await pool.query('SELECT id, name, join_code FROM leagues WHERE join_code = $1', [code]);
      return res.status(201).json(r.rows[0]);
    } catch (e) {
      if (e.code !== '23505') throw e;
    }
  }
  res.status(500).json({ error: 'Could not create league, try again' });
}));

app.post('/api/leagues/join', auth, wrap(async (req, res) => {
  const code = (req.body.code || '').trim().toUpperCase();
  const l = await pool.query('SELECT id, name, join_code FROM leagues WHERE join_code = $1', [code]);
  if (!l.rowCount) return res.status(404).json({ error: 'No league with that code' });
  await pool.query(
    'INSERT INTO league_members (league_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING',
    [l.rows[0].id, req.userId]
  );
  res.json(l.rows[0]);
}));

// ---------- Games and picks ----------
app.get('/api/games', auth, wrap(async (req, res) => {
  const r = await pool.query(
    "SELECT * FROM games WHERE kickoff > now() - interval '7 days' ORDER BY kickoff"
  );
  res.json(r.rows);
}));

app.get('/api/leagues/:id/picks', auth, wrap(async (req, res) => {
  const leagueId = await requireMember(req, res);
  if (leagueId === null) return;
  const r = await pool.query(
    'SELECT game_id, picked_team FROM picks WHERE league_id = $1 AND user_id = $2',
    [leagueId, req.userId]
  );
  res.json(r.rows);
}));

app.post('/api/leagues/:id/picks', auth, wrap(async (req, res) => {
  const leagueId = await requireMember(req, res);
  if (leagueId === null) return;
  const gameId = parseInt(req.body.game_id, 10);
  if (!Number.isInteger(gameId)) return res.status(400).json({ error: 'Bad game' });
  const g = await pool.query('SELECT * FROM games WHERE id = $1', [gameId]);
  if (!g.rowCount) return res.status(404).json({ error: 'Game not found' });
  const game = g.rows[0];
  if (new Date(game.kickoff) <= new Date()) {
    return res.status(400).json({ error: 'Picks are locked for this game' });
  }
  const team = req.body.picked_team;
  if (team !== game.home_team && team !== game.away_team) {
    return res.status(400).json({ error: 'Pick one of the two teams' });
  }
  await pool.query(
    `INSERT INTO picks (user_id, league_id, game_id, picked_team)
     VALUES ($1, $2, $3, $4)
     ON CONFLICT (user_id, league_id, game_id) DO UPDATE SET picked_team = EXCLUDED.picked_team`,
    [req.userId, leagueId, gameId, team]
  );
  res.json({ ok: true });
}));

app.get('/api/leagues/:id/leaderboard', auth, wrap(async (req, res) => {
  const leagueId = await requireMember(req, res);
  if (leagueId === null) return;
  const r = await pool.query(
    `SELECT u.id, u.name,
            COUNT(p.id)::int AS total,
            (COUNT(*) FILTER (WHERE g.home_score IS NOT NULL AND g.away_score IS NOT NULL AND (
               (g.home_score > g.away_score AND p.picked_team = g.home_team) OR
               (g.away_score > g.home_score AND p.picked_team = g.away_team)
            )))::int AS correct
     FROM league_members lm
     JOIN users u ON u.id = lm.user_id
     LEFT JOIN picks p ON p.user_id = u.id AND p.league_id = lm.league_id
     LEFT JOIN games g ON g.id = p.game_id
     WHERE lm.league_id = $1
     GROUP BY u.id, u.name
     ORDER BY correct DESC, u.name`,
    [leagueId]
  );
  res.json(r.rows);
}));

app.listen(3000, () => console.log('API running on port 3000'));

