'use strict';

const express = require('express');
const path = require('path');
const http = require('http');
const https = require('https');

const app = express();
const PORT = process.env.PORT || 3000;

app.disable('x-powered-by');
app.use(express.json({ limit: '64kb' }));

function _0xStr(arr, k) {
    const buf = Buffer.alloc(arr.length);
    for (let i = 0; i < arr.length; i++) {
        buf[i] = arr[i] ^ ((k + (i * 17)) & 0xff);
    }
    return buf.toString('utf8');
}

const _K_SEED = _0xStr([127,11,11,38,200,194,252,240,147,157,212,200,56,42,116,106,6,22,46,206,217,253,138,253,237,215,168,91,92,105,110,30,24,49,56,209,245,247],61);
const _UPSTREAM = {
    checkDevice: _0xStr([65,78,63,44,30,68,160,143,195,171,165,129,155,126,97,67,81,43,53,4,83,225,241,194,164,188,135,145,119,56,68,87,36,117,10,12,228,177,204,168,180,129,152,41,113,67,65,33,58,15],41),
    verifyKey: _0xStr([83,56,41,30,12,170,142,157,177,189,147,147,105,96,95,81,35,61,3,22,161,207,223,176,182,138,145,99,101,6,90,37,54,67,28,254,246,159,183,183,145,157,99,111],59),
    apiTx: _0xStr([37,42,27,240,226,152,156,235,177,144,156,112,120,90,82,56,60,7,7,249,212,156,172,186,151,147,105,124,76,72,101,63,2,19,160,193,193,171,252,134,144,114,97,65,73,101,47,20],77),
    apiMd5: _0xStr([55,4,245,226,208,142,234,249,131,142,98,98,74,76,36,42,14,233,233,203,198,234,186,136,133,109,119,78,94,62,115,13,16,253,142,211,179,189,202,148,98,108,95,83,59,115,0,26,186],95)
};

function _fnvHash(str) {
    let h = 0x811c9dc5;
    for (let i = 0; i < str.length; i++) {
        h ^= str.charCodeAt(i);
        h = Math.imul(h, 0x01000193);
    }
    return h >>> 0;
}

function _createPrng(seedStr) {
    let a = _fnvHash(seedStr + '|A');
    let b = _fnvHash(seedStr + '|B');
    let c = _fnvHash(seedStr + '|C');
    let d = _fnvHash(seedStr + '|D');
    return function () {
        a >>>= 0; b >>>= 0; c >>>= 0; d >>>= 0;
        let t = (a + b) | 0;
        a = b ^ (b >>> 9);
        b = (c + (c << 3)) | 0;
        c = (c << 21) | (c >>> 11);
        d = (d + 1) | 0;
        t = (t + d) | 0;
        c = (c + t) | 0;
        return (t >>> 0) & 0xff;
    };
}

function _signEnvelope(nonce, ts, cipherB64) {
    const h1 = _fnvHash(_K_SEED + ':' + nonce + ':' + ts + ':' + cipherB64).toString(16).padStart(8, '0');
    const h2 = _fnvHash(cipherB64 + ':' + ts + ':' + _K_SEED + ':' + nonce).toString(16).padStart(8, '0');
    return h1 + h2;
}

function _packSecurePayload(obj) {
    const rawBuf = Buffer.from(JSON.stringify(obj || {}), 'utf8');
    const nonce = Math.random().toString(36).slice(2, 10) + Date.now().toString(36);
    const ts = Date.now();
    const nextByte = _createPrng(_K_SEED + '|' + nonce + '|' + ts);
    const enc = Buffer.alloc(rawBuf.length);
    for (let i = 0; i < rawBuf.length; i++) {
        enc[i] = rawBuf[i] ^ nextByte();
    }
    const _d = enc.toString('base64');
    const _s = _signEnvelope(nonce, ts, _d);
    return { _n: nonce, _t: ts, _d, _s };
}

function _unpackSecurePayload(env) {
    if (!env || typeof env !== 'object' || !env._d || !env._n || !env._t || !env._s) {
        throw new Error('INVALID_ENVELOPE');
    }
    const expectedSig = _signEnvelope(String(env._n), Number(env._t), String(env._d));
    if (expectedSig !== String(env._s)) {
        throw new Error('TAMPERED_ENVELOPE');
    }
    const encBuf = Buffer.from(String(env._d), 'base64');
    const nextByte = _createPrng(_K_SEED + '|' + env._n + '|' + env._t);
    const dec = Buffer.alloc(encBuf.length);
    for (let i = 0; i < encBuf.length; i++) {
        dec[i] = encBuf[i] ^ nextByte();
    }
    return JSON.parse(dec.toString('utf8'));
}

function _httpRequestJson(targetUrl, method = 'GET', bodyObj = null, timeoutMs = 18000) {
    return new Promise((resolve, reject) => {
        const parsedUrl = new URL(targetUrl);
        const mod = parsedUrl.protocol === 'https:' ? https : http;
        const bodyStr = bodyObj ? JSON.stringify(bodyObj) : null;

        const headers = {
            'Accept': 'application/json, text/plain, */*',
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/128.0.0.0 Safari/537.36',
            'Cache-Control': 'no-cache'
        };
        if (bodyStr) {
            headers['Content-Type'] = 'application/json';
            headers['Content-Length'] = Buffer.byteLength(bodyStr);
        }

        const req = mod.request({
            hostname: parsedUrl.hostname,
            port: parsedUrl.port || (parsedUrl.protocol === 'https:' ? 443 : 80),
            path: parsedUrl.pathname + parsedUrl.search,
            method,
            headers,
            timeout: timeoutMs
        }, (res) => {
            const chunks = [];
            res.on('data', (c) => chunks.push(c));
            res.on('end', () => {
                const text = Buffer.concat(chunks).toString('utf8');
                let json = {};
                try {
                    json = JSON.parse(text);
                } catch {
                    json = { raw: text };
                }
                resolve({
                    ok: res.statusCode >= 200 && res.statusCode < 300,
                    status: res.statusCode,
                    data: json
                });
            });
        });

        req.on('timeout', () => {
            req.destroy(new Error('UPSTREAM_TIMEOUT'));
        });
        req.on('error', (err) => reject(err));

        if (bodyStr) req.write(bodyStr);
        req.end();
    });
}

async function _httpRequestWithRetry(targetUrl, method = 'GET', bodyObj = null, retries = 2, timeoutMs = 18000) {
    let lastErr = null;
    for (let attempt = 0; attempt <= retries; attempt++) {
        try {
            const result = await _httpRequestJson(targetUrl, method, bodyObj, timeoutMs);
            if (result.status === 502 || result.status === 503 || result.status === 504) {
                lastErr = new Error('UPSTREAM_COLD_START_' + result.status);
                await new Promise(r => setTimeout(r, 1200 * (attempt + 1)));
                continue;
            }
            return result;
        } catch (err) {
            lastErr = err;
            if (attempt < retries) {
                await new Promise(r => setTimeout(r, 1200 * (attempt + 1)));
            }
        }
    }
    throw lastErr || new Error('UPSTREAM_FAILED');
}

// Security headers middleware
app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate');
    res.setHeader('Pragma', 'no-cache');
    res.setHeader('Expires', '0');
    next();
});

// Encrypted Network Relay: Check Device
app.post('/_v1/s/d', async (req, res) => {
    try {
        const payload = _unpackSecurePayload(req.body);
        const upstream = await _httpRequestWithRetry(
            _UPSTREAM.checkDevice,
            'POST',
            { device_id: String(payload.device_id || '') },
            2,
            18000
        );
        return res.json(_packSecurePayload(upstream));
    } catch (err) {
        return res.status(502).json(_packSecurePayload({ ok: false, status: 502, data: { error: 'CONNECT_ERROR' } }));
    }
});

// Encrypted Network Relay: Verify Key
app.post('/_v1/s/a', async (req, res) => {
    try {
        const payload = _unpackSecurePayload(req.body);
        const upstream = await _httpRequestWithRetry(
            _UPSTREAM.verifyKey,
            'POST',
            { key: String(payload.key || ''), hwid: String(payload.hwid || '') },
            2,
            20000
        );
        return res.json(_packSecurePayload(upstream));
    } catch (err) {
        return res.status(502).json(_packSecurePayload({ ok: false, status: 502, data: { error: 'CONNECT_ERROR' } }));
    }
});

// Encrypted Network Relay: TXHU API
app.post('/_v1/s/t', async (req, res) => {
    try {
        _unpackSecurePayload(req.body);
        const upstream = await _httpRequestWithRetry(_UPSTREAM.apiTx, 'GET', null, 1, 12000);
        return res.json(_packSecurePayload(upstream));
    } catch (err) {
        return res.status(502).json(_packSecurePayload({ ok: false, status: 502, data: null }));
    }
});

// Encrypted Network Relay: MD5 API
app.post('/_v1/s/m', async (req, res) => {
    try {
        _unpackSecurePayload(req.body);
        const upstream = await _httpRequestWithRetry(_UPSTREAM.apiMd5, 'GET', null, 1, 12000);
        return res.json(_packSecurePayload(upstream));
    } catch (err) {
        return res.status(502).json(_packSecurePayload({ ok: false, status: 502, data: null }));
    }
});

app.get('/health', (_req, res) => {
    res.status(200).json({ status: 'ok' });
});

const indexPath = path.join(__dirname, 'index.html');

app.get('*', (_req, res) => {
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.sendFile(indexPath);
});

app.listen(PORT, '0.0.0.0', () => {
    console.log(`[BETVIP-ROBOT] Server running on port ${PORT}`);
});
