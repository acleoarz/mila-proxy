// server.js
// Прокси-сервер MilaCLI.
//
// Задача: держать реальный API-ключ провайдера ТОЛЬКО здесь, на сервере.
// CLI-клиенты никогда его не видят — они стучатся сюда, сюда же передают
// свой лицензионный ключ MilaCLI+ (RequestCode#подпись, тот же формат,
// что выдаёт `mila issue-key`), сервер проверяет подпись публичным ключом
// и, если она верна, сам подставляет настоящий ключ провайдера и
// пересылает запрос дальше.
//
// Переменные окружения (задаются в панели Render → Environment):
//   PROVIDER_BASE_URL          — куда реально пересылать запросы (например https://aihub.071129.xyz/v1)
//   PROVIDER_API_KEY           — твой настоящий ключ провайдера (СЕКРЕТ, не публикуется нигде)
//   MILA_LICENSE_PRIVATE_KEY   — приватный ключ для подписи лицензий MilaCLI+ (СЕКРЕТ)
//   ADMIN_SECRET_KEY            — твой личный пароль для вызова /issue-key (СЕКРЕТ, придумай сам, например длинная случайная строка)
//   PORT                        — порт (Render подставляет сам, локально можно не задавать)

import express from 'express';
import crypto from 'node:crypto';

const app = express();
app.use(express.json({ limit: '10mb' }));

const PROVIDER_BASE_URL = process.env.PROVIDER_BASE_URL;
const PROVIDER_API_KEY = process.env.PROVIDER_API_KEY;
const MILA_LICENSE_PRIVATE_KEY = process.env.MILA_LICENSE_PRIVATE_KEY;
const ADMIN_SECRET_KEY = process.env.ADMIN_SECRET_KEY;
const PORT = process.env.PORT || 3000;

if (!PROVIDER_BASE_URL || !PROVIDER_API_KEY) {
  console.error('✖ Не заданы PROVIDER_BASE_URL и/или PROVIDER_API_KEY в переменных окружения.');
  process.exit(1);
}

// Тот же публичный ключ, что и в src/license.js — им можно ТОЛЬКО проверять
// подписи, создать новую без приватного ключа нельзя.
const LICENSE_PUBLIC_KEY_DER_BASE64 =
  'MCowBQYDK2VwAyEAt4epBjHRSqJpLjiL3pAojp9OiRNJMaA7SmkJiE4gFU8=';

function getPublicKeyObject() {
  return crypto.createPublicKey({
    key: Buffer.from(LICENSE_PUBLIC_KEY_DER_BASE64, 'base64'),
    format: 'der',
    type: 'spki',
  });
}

/**
 * Проверяет лицензионный ключ вида "REQUESTCODE#подпись".
 * В отличие от клиентской verifyLicenseKey() из license.js, здесь мы НЕ
 * сверяем RequestCode с локальным HWID (сервер сам по себе устройства не
 * имеет) — просто проверяем, что подпись действительно сделана держателем
 * приватного ключа именно для этого RequestCode. Это доказывает, что
 * пользователь получил ключ от тебя, а не подделал его.
 */
function verifyLicenseSignature(licenseKey) {
  if (!licenseKey || !licenseKey.includes('#')) {
    return { valid: false, reason: 'Некорректный формат ключа.' };
  }
  const [requestCodeRaw, signatureB64] = licenseKey.trim().split('#');
  const requestCode = (requestCodeRaw || '').toUpperCase();
  if (!signatureB64) return { valid: false, reason: 'Некорректный формат ключа.' };

  try {
    const publicKey = getPublicKeyObject();
    const isValid = crypto.verify(
      null,
      Buffer.from(requestCode),
      publicKey,
      Buffer.from(signatureB64, 'base64url'),
    );
    return { valid: isValid, reason: isValid ? null : 'Подпись недействительна.' };
  } catch (err) {
    return { valid: false, reason: `Ошибка проверки подписи: ${err.message}` };
  }
}

/** Простейший rate-limit в памяти: не больше N запросов в минуту на один RequestCode. */
const RATE_LIMIT_PER_MINUTE = 30;
const requestLog = new Map(); // requestCode -> [timestamps]

function isRateLimited(requestCode) {
  const now = Date.now();
  const windowStart = now - 60_000;
  const timestamps = (requestLog.get(requestCode) || []).filter((t) => t > windowStart);
  timestamps.push(now);
  requestLog.set(requestCode, timestamps);
  return timestamps.length > RATE_LIMIT_PER_MINUTE;
}

/** Middleware: требует заголовок X-Mila-License с валидным ключом активации. */
function requireLicense(req, res, next) {
  const licenseKey = req.header('x-mila-license');
  if (!licenseKey) {
    return res.status(401).json({ error: 'Отсутствует заголовок X-Mila-License.' });
  }
  const { valid, reason } = verifyLicenseSignature(licenseKey);
  if (!valid) {
    return res.status(403).json({ error: `Лицензия не принята: ${reason}` });
  }
  const requestCode = licenseKey.split('#')[0].toUpperCase();
  if (isRateLimited(requestCode)) {
    return res.status(429).json({ error: 'Превышен лимит запросов, попробуй чуть позже.' });
  }
  req.requestCode = requestCode;
  next();
}

function getPrivateKeyObject(privateKeyBase64) {
  return crypto.createPrivateKey({
    key: Buffer.from(privateKeyBase64, 'base64'),
    format: 'der',
    type: 'pkcs8',
  });
}

/** Подписывает RequestCode приватным ключом — та же логика, что в license.js/issueLicenseKey. */
function issueLicenseKey(requestCode, privateKeyBase64) {
  const normalized = requestCode.trim().toUpperCase();
  const privateKey = getPrivateKeyObject(privateKeyBase64);
  const signature = crypto.sign(null, Buffer.from(normalized), privateKey);
  const signatureB64url = signature.toString('base64url');
  return `${normalized}#${signatureB64url}`;
}

app.get('/health', (req, res) => res.json({ ok: true }));

/**
 * Выдача лицензионного ключа MilaCLI+ по RequestCode покупателя.
 * Доступно ТОЛЬКО тебе — требует заголовок X-Admin-Secret с ADMIN_SECRET_KEY.
 * Приватный ключ живёт только здесь, на сервере — нигде в твоих локальных
 * файлах или в CLI, который раздаётся пользователям, он не хранится.
 *
 * Использование (например, через curl или Termux):
 *   curl -X POST https://mila-proxy-4jga.onrender.com/issue-key \
 *     -H "X-Admin-Secret: твой_ADMIN_SECRET_KEY" \
 *     -H "Content-Type: application/json" \
 *     -d '{"requestCode":"4LZXS-DL8YZ"}'
 */
app.post('/issue-key', (req, res) => {
  if (!MILA_LICENSE_PRIVATE_KEY) {
    return res.status(500).json({ error: 'MILA_LICENSE_PRIVATE_KEY не задан на сервере.' });
  }
  if (!ADMIN_SECRET_KEY) {
    return res.status(500).json({ error: 'ADMIN_SECRET_KEY не задан на сервере — эндпоинт отключён из соображений безопасности.' });
  }
  const providedSecret = req.header('x-admin-secret');
  if (!providedSecret || providedSecret !== ADMIN_SECRET_KEY) {
    return res.status(401).json({ error: 'Неверный или отсутствующий X-Admin-Secret.' });
  }

  const requestCode = req.body?.requestCode;
  if (!requestCode || typeof requestCode !== 'string') {
    return res.status(400).json({ error: 'Нужно передать requestCode в теле запроса.' });
  }

  try {
    const activationKey = issueLicenseKey(requestCode, MILA_LICENSE_PRIVATE_KEY);
    return res.json({ activationKey, requestCode: requestCode.trim().toUpperCase() });
  } catch (err) {
    return res.status(500).json({ error: `Ошибка генерации ключа: ${err.message}` });
  }
});

/**
 * Проксирует любой путь под /v1/* к настоящему провайдеру, подставляя
 * реальный API-ключ на своей стороне. Поддерживает потоковые (SSE) ответы —
 * что нужно для agent.js, который читает stream: true.
 */
app.all('/v1/*', requireLicense, async (req, res) => {
  const targetUrl = PROVIDER_BASE_URL.replace(/\/+$/, '') + req.originalUrl;

  try {
    const upstream = await fetch(targetUrl, {
      method: req.method,
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${PROVIDER_API_KEY}`,
      },
      body: ['GET', 'HEAD'].includes(req.method) ? undefined : JSON.stringify(req.body),
    });

    res.status(upstream.status);
    upstream.headers.forEach((value, key) => {
      // Не пробрасываем заголовки, которые могут сломать ответ прокси (encoding и т.п.)
      if (!['content-encoding', 'content-length', 'transfer-encoding'].includes(key.toLowerCase())) {
        res.setHeader(key, value);
      }
    });

    if (!upstream.body) {
      return res.end();
    }

    // Стримим ответ 1:1 клиенту (важно для SSE / stream: true у провайдера).
    const reader = upstream.body.getReader();
    const pump = async () => {
      const { done, value } = await reader.read();
      if (done) return res.end();
      res.write(Buffer.from(value));
      return pump();
    };
    await pump();
  } catch (err) {
    console.error('Ошибка проксирования:', err);
    if (!res.headersSent) {
      res.status(502).json({ error: `Не удалось связаться с провайдером: ${err.message}` });
    } else {
      res.end();
    }
  }
});

app.listen(PORT, () => {
  console.log(`Mila proxy запущен на порту ${PORT}, пересылает на ${PROVIDER_BASE_URL}`);
});
