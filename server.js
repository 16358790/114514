require('dotenv').config();
const express = require('express');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const nodemailer = require('nodemailer');
const cookieParser = require('cookie-parser');
const cors = require('cors');
const svgCaptcha = require('svg-captcha');
const fs = require('fs');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'nxbusgps_secret_key_change_in_production';
const JWT_EXPIRES = '7d';

app.use(cors());
app.use(express.json());
app.use(cookieParser());
app.use(express.static(path.join(__dirname)));

const DATA_DIR = path.join(__dirname, 'data');
if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR);

const USERS_FILE = path.join(DATA_DIR, 'users.json');
const CODES_FILE = path.join(DATA_DIR, 'codes.json');

function readJSON(filepath, fallback) {
    try {
        if (fs.existsSync(filepath)) return JSON.parse(fs.readFileSync(filepath, 'utf-8'));
    } catch (e) {}
    return fallback;
}

function writeJSON(filepath, data) {
    fs.writeFileSync(filepath, JSON.stringify(data, null, 2), 'utf-8');
}

const transporter = nodemailer.createTransport({
    host: process.env.SMTP_HOST || 'smtp.qq.com',
    port: parseInt(process.env.SMTP_PORT) || 465,
    secure: true,
    auth: {
        user: process.env.SMTP_USER || '',
        pass: process.env.SMTP_PASS || ''
    }
});

const captchaStore = new Map();

function generateCode() {
    return String(Math.floor(100000 + Math.random() * 900000));
}

function authMiddleware(req, res, next) {
    const token = req.cookies.token || req.headers.authorization?.replace('Bearer ', '');
    if (!token) return res.status(401).json({ error: '未登录' });
    try {
        const decoded = jwt.verify(token, JWT_SECRET);
        req.user = decoded;
        next();
    } catch (e) {
        return res.status(401).json({ error: '登录已过期' });
    }
}

function adminMiddleware(req, res, next) {
    if (!req.user || req.user.role !== 'admin') {
        return res.status(403).json({ error: '无管理员权限' });
    }
    next();
}

app.get('/api/captcha', (req, res) => {
    const captcha = svgCaptcha.create({
        size: 4,
        noise: 3,
        color: true,
        background: '#1a1a1a',
        width: 120,
        height: 40
    });
    const captchaId = Date.now().toString(36) + Math.random().toString(36).substr(2, 6);
    captchaStore.set(captchaId, { text: captcha.text.toLowerCase(), expires: Date.now() + 300000 });
    setTimeout(() => captchaStore.delete(captchaId), 300000);
    res.type('svg');
    res.set('X-Captcha-Id', captchaId);
    res.send(captcha.data);
});

app.post('/api/send-code', (req, res) => {
    const { email, captchaId, captchaCode } = req.body;
    if (!email || !captchaId || !captchaCode) {
        return res.status(400).json({ error: '参数不完整' });
    }
    if (!email.endsWith('@qq.com')) {
        return res.status(400).json({ error: '仅支持QQ邮箱注册' });
    }
    const stored = captchaStore.get(captchaId);
    if (!stored || stored.text !== captchaCode.toLowerCase() || stored.expires < Date.now()) {
        return res.status(400).json({ error: '人机验证码错误或已过期' });
    }
    captchaStore.delete(captchaId);

    const users = readJSON(USERS_FILE, []);
    if (users.find(u => u.email === email)) {
        return res.status(400).json({ error: '该邮箱已注册' });
    }

    const code = generateCode();
    const codes = readJSON(CODES_FILE, {});
    codes[email] = { code, expires: Date.now() + 300000, used: false };
    writeJSON(CODES_FILE, codes);

    if (!process.env.SMTP_USER) {
        console.log(`[DEV] 验证码: ${code} -> ${email}`);
        return res.json({ message: '验证码已发送（开发模式，验证码: ' + code + '）' });
    }

    transporter.sendMail({
        from: `"NXBusGPS" <${process.env.SMTP_USER}>`,
        to: email,
        subject: 'NXBusGPS 注册验证码',
        html: `<div style="max-width:480px;margin:0 auto;padding:32px;background:#111;border-radius:12px;font-family:sans-serif;color:#eee;">
            <h2 style="color:#ff6600;text-align:center;">NXBusGPS 注册验证码</h2>
            <p style="text-align:center;font-size:14px;color:#aaa;">您的注册验证码为：</p>
            <div style="text-align:center;font-size:36px;font-weight:bold;color:#ff6600;letter-spacing:8px;padding:16px 0;">${code}</div>
            <p style="text-align:center;font-size:12px;color:#666;">验证码5分钟内有效，请勿泄露给他人</p>
        </div>`
    }).then(() => {
        res.json({ message: '验证码已发送到您的QQ邮箱' });
    }).catch(err => {
        console.error('邮件发送失败:', err);
        res.status(500).json({ error: '验证码发送失败，请稍后重试' });
    });
});

app.post('/api/register', (req, res) => {
    const { email, password, code } = req.body;
    if (!email || !password || !code) {
        return res.status(400).json({ error: '参数不完整' });
    }
    if (!email.endsWith('@qq.com')) {
        return res.status(400).json({ error: '仅支持QQ邮箱注册' });
    }
    if (password.length < 6) {
        return res.status(400).json({ error: '密码至少6位' });
    }

    const codes = readJSON(CODES_FILE, {});
    const stored = codes[email];
    if (!stored || stored.code !== code || stored.expires < Date.now() || stored.used) {
        return res.status(400).json({ error: '验证码错误或已过期' });
    }

    const users = readJSON(USERS_FILE, []);
    if (users.find(u => u.email === email)) {
        return res.status(400).json({ error: '该邮箱已注册' });
    }

    const hashed = bcrypt.hashSync(password, 10);
    const user = {
        id: Date.now().toString(36) + Math.random().toString(36).substr(2, 4),
        email,
        password: hashed,
        role: users.length === 0 ? 'admin' : 'user',
        createdAt: new Date().toISOString()
    };
    users.push(user);
    writeJSON(USERS_FILE, users);

    stored.used = true;
    writeJSON(CODES_FILE, codes);

    const token = jwt.sign({ id: user.id, email: user.email, role: user.role }, JWT_SECRET, { expiresIn: JWT_EXPIRES });
    res.cookie('token', token, { httpOnly: true, maxAge: 7 * 24 * 3600 * 1000, sameSite: 'lax' });
    res.json({ message: '注册成功', user: { id: user.id, email: user.email, role: user.role }, token });
});

app.post('/api/login', (req, res) => {
    const { email, password } = req.body;
    if (!email || !password) {
        return res.status(400).json({ error: '参数不完整' });
    }

    const users = readJSON(USERS_FILE, []);
    const user = users.find(u => u.email === email);
    if (!user) {
        return res.status(400).json({ error: '邮箱未注册' });
    }
    if (!bcrypt.compareSync(password, user.password)) {
        return res.status(400).json({ error: '密码错误' });
    }

    const token = jwt.sign({ id: user.id, email: user.email, role: user.role }, JWT_SECRET, { expiresIn: JWT_EXPIRES });
    res.cookie('token', token, { httpOnly: true, maxAge: 7 * 24 * 3600 * 1000, sameSite: 'lax' });
    res.json({ message: '登录成功', user: { id: user.id, email: user.email, role: user.role }, token });
});

app.post('/api/logout', (req, res) => {
    res.clearCookie('token');
    res.json({ message: '已退出登录' });
});

app.get('/api/me', authMiddleware, (req, res) => {
    const users = readJSON(USERS_FILE, []);
    const user = users.find(u => u.id === req.user.id);
    if (!user) return res.status(404).json({ error: '用户不存在' });
    res.json({ id: user.id, email: user.email, role: user.role, createdAt: user.createdAt });
});

app.get('/api/admin/users', authMiddleware, adminMiddleware, (req, res) => {
    const users = readJSON(USERS_FILE, []);
    res.json(users.map(u => ({ id: u.id, email: u.email, role: u.role, createdAt: u.createdAt })));
});

app.delete('/api/admin/users/:id', authMiddleware, adminMiddleware, (req, res) => {
    const users = readJSON(USERS_FILE, []);
    const idx = users.findIndex(u => u.id === req.params.id);
    if (idx === -1) return res.status(404).json({ error: '用户不存在' });
    if (users[idx].role === 'admin') return res.status(400).json({ error: '不能删除管理员' });
    users.splice(idx, 1);
    writeJSON(USERS_FILE, users);
    res.json({ message: '用户已删除' });
});

app.put('/api/admin/users/:id/role', authMiddleware, adminMiddleware, (req, res) => {
    const { role } = req.body;
    if (!['user', 'admin'].includes(role)) return res.status(400).json({ error: '无效角色' });
    const users = readJSON(USERS_FILE, []);
    const user = users.find(u => u.id === req.params.id);
    if (!user) return res.status(404).json({ error: '用户不存在' });
    user.role = role;
    writeJSON(USERS_FILE, users);
    res.json({ message: '角色已更新' });
});

app.get('/api/admin/stats', authMiddleware, adminMiddleware, (req, res) => {
    const users = readJSON(USERS_FILE, []);
    res.json({
        totalUsers: users.length,
        adminCount: users.filter(u => u.role === 'admin').length,
        userCount: users.filter(u => u.role === 'user').length
    });
});

app.listen(PORT, () => {
    console.log(`NXBusGPS Server running on http://localhost:${PORT}`);
    if (!process.env.SMTP_USER) {
        console.log('[WARN] SMTP not configured. Email verification codes will be shown in console.');
    }
});
