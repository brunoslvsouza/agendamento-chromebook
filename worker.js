const DB_URL = "https://agendamento-chromebook-d98f2-default-rtdb.firebaseio.com";

const MAX_ATTEMPTS = 5;
const LOCKOUT_SECONDS = 600; // 10 minutos

// =========================================================================
// 1. SEGURANÇA HTTP & CSP COM NONCE DINÂMICO (SEM 'unsafe-inline')
// =========================================================================
function buildSecurityHeaders(nonce = null) {
  const scriptSrc = nonce
    ? `script-src 'self' 'nonce-${nonce}' https://cdn.tailwindcss.com https://cdnjs.cloudflare.com https://cdn.jsdelivr.net https://www.gstatic.com https://*.firebaseio.com`
    : `script-src 'self'`;

  return {
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
    "Content-Security-Policy": [
      "default-src 'self'",
      scriptSrc,
      "style-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com",
      "font-src 'self' https://cdnjs.cloudflare.com data:",
      "img-src 'self' data: https:",
      "connect-src 'self' https://*.googleapis.com https://*.firebaseio.com wss://*.firebaseio.com https://identitytoolkit.googleapis.com https://securetoken.googleapis.com",
      "frame-src 'self' https://*.firebaseapp.com",
      "object-src 'none'",
      "base-uri 'self'"
    ].join("; ")
  };
}

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=UTF-8",
      ...buildSecurityHeaders()
    }
  });
}

// =========================================================================
// 2. RATE LIMITING PERSISTENTE VIA CLOUDFLARE CACHE API
// =========================================================================
async function checkRateLimitPersistent(key) {
  const cache = caches.default;
  const cacheUrl = new Request(`https://ratelimit.internal/${encodeURIComponent(key)}`);
  const cached = await cache.match(cacheUrl);
  if (!cached) return { allowed: true, count: 0 };

  const data = await cached.json();
  const now = Date.now();
  if (now > data.expiresAt) {
    await cache.delete(cacheUrl);
    return { allowed: true, count: 0 };
  }
  if (data.count >= MAX_ATTEMPTS) {
    const remainingMin = Math.max(1, Math.ceil((data.expiresAt - now) / 60000));
    return { allowed: false, remainingMin };
  }
  return { allowed: true, count: data.count };
}

async function registerFailedAttemptPersistent(key) {
  const cache = caches.default;
  const cacheUrl = new Request(`https://ratelimit.internal/${encodeURIComponent(key)}`);
  const cached = await cache.match(cacheUrl);
  const now = Date.now();

  let count = 1;
  let expiresAt = now + LOCKOUT_SECONDS * 1000;

  if (cached) {
    const prev = await cached.json();
    if (now <= prev.expiresAt) {
      count = prev.count + 1;
      expiresAt = prev.expiresAt;
    }
  }

  const ttl = Math.max(1, Math.ceil((expiresAt - now) / 1000));
  await cache.put(
    cacheUrl,
    new Response(JSON.stringify({ count, expiresAt }), {
      headers: { "Cache-Control": `max-age=${ttl}` }
    })
  );
}

async function clearRateLimitPersistent(key) {
  const cache = caches.default;
  const cacheUrl = new Request(`https://ratelimit.internal/${encodeURIComponent(key)}`);
  await cache.delete(cacheUrl);
}

// =========================================================================
// 3. CRIPTOGRAFIA PBKDF2 + VALIDAÇÃO ESTRITA DE DADOS NO SERVIDOR
// =========================================================================
function generateRandomSaltHex(byteLength = 16) {
  const array = new Uint8Array(byteLength);
  crypto.getRandomValues(array);
  return Array.from(array).map(b => b.toString(16).padStart(2, "0")).join("");
}

async function derivePinHashPBKDF2(pin, saltHex) {
  const encoder = new TextEncoder();
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    encoder.encode(pin),
    { name: "PBKDF2" },
    false,
    ["deriveBits"]
  );
  const saltBytes = new Uint8Array(saltHex.match(/.{1,2}/g).map(b => parseInt(b, 16)));
  const derivedBits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: saltBytes, iterations: 100000, hash: "SHA-256" },
    keyMaterial,
    256
  );
  return Array.from(new Uint8Array(derivedBits)).map(b => b.toString(16).padStart(2, "0")).join("");
}

async function legacySha256(text) {
  const encoder = new TextEncoder();
  const hashBuffer = await crypto.subtle.digest("SHA-256", encoder.encode(text));
  return Array.from(new Uint8Array(hashBuffer)).map(b => b.toString(16).padStart(2, "0")).join("");
}

async function verifyPinAgainstSecret(secretObj, pin) {
  if (!pin || !secretObj) return false;
  if (secretObj.pinSalt && secretObj.pinHash) {
    const derived = await derivePinHashPBKDF2(pin, secretObj.pinSalt);
    return derived === secretObj.pinHash;
  }
  if (secretObj.pinHash) {
    return (await legacySha256(pin)) === secretObj.pinHash;
  }
  return secretObj.pin === pin;
}

function timeToMinutes(timeStr) {
  const [h, m] = timeStr.split(":").map(Number);
  return h * 60 + m;
}

function sanitizeText(str, maxLen) {
  if (typeof str !== "string") return "";
  return str.replace(/[\u0000-\u001F\u007F<>]/g, "").trim().slice(0, maxLen);
}

function validateBookingPayload(payload, maxStock) {
  const professor = sanitizeText(payload.professor, 80);
  const sala = sanitizeText(payload.sala, 50);
  const turma = sanitizeText(payload.turma, 50);
  const date = typeof payload.date === "string" ? payload.date.trim() : "";
  const startTime = typeof payload.startTime === "string" ? payload.startTime.trim() : "";
  const endTime = typeof payload.endTime === "string" ? payload.endTime.trim() : "";
  const deviceType = payload.deviceType === "tablet" ? "tablet" : "chromebook";
  const quantity = Number(payload.quantity);

  if (professor.length < 2) return { error: "Nome do professor inválido." };
  if (sala.length < 1 || turma.length < 1) return { error: "Sala e turma são obrigatórios." };
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) return { error: "Formato de data inválido (esperado YYYY-MM-DD)." };
  if (!/^([01]\d|2[0-3]):[0-5]\d$/.test(startTime) || !/^([01]\d|2[0-3]):[0-5]\d$/.test(endTime)) {
    return { error: "Formato de horário inválido (esperado HH:MM)." };
  }

  const startMin = timeToMinutes(startTime);
  const endMin = timeToMinutes(endTime);
  if (endMin <= startMin || startMin < 7 * 60 || endMin > 21 * 60) {
    return { error: "Horário fora do expediente permitido (07:00 às 21:00)." };
  }

  if (!Number.isInteger(quantity) || quantity < 1 || quantity > maxStock) {
    return { error: `Quantidade inválida (permitido de 1 até ${maxStock}).` };
  }

  return {
    valid: true,
    clean: { professor, sala, turma, date, startTime, endTime, quantity, deviceType }
  };
}

function checkAvailabilityServer(allReservations, cleanBooking, maxStock, ignoreId = null) {
  const reqStart = timeToMinutes(cleanBooking.startTime);
  const reqEnd = timeToMinutes(cleanBooking.endTime);

  const sameDayBookings = Object.entries(allReservations || {})
    .filter(([id, r]) =>
      id !== ignoreId &&
      r &&
      r.date === cleanBooking.date &&
      (r.deviceType || "chromebook") === cleanBooking.deviceType
    )
    .map(([, r]) => r);

  let maxConcurrent = 0;
  for (let t = reqStart; t < reqEnd; t++) {
    let used = 0;
    for (const r of sameDayBookings) {
      if (t >= timeToMinutes(r.startTime) && t < timeToMinutes(r.endTime)) {
        used += Number(r.quantity) || 0;
      }
    }
    if (used > maxConcurrent) maxConcurrent = used;
  }

  const available = maxStock - maxConcurrent;
  return { ok: cleanBooking.quantity <= available, available: Math.max(0, available) };
}

// =========================================================================
// 4. HANDLER PRINCIPAL DO CLOUDFLARE WORKER
// =========================================================================
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const clientIp = request.headers.get("CF-Connecting-IP") || "unknown";

    // =======================================================================
    // ROTA A: CRIAR RESERVA(S) NO SERVIDOR (SEPARA SEGREDO DO DADO PÚBLICO)
    // =======================================================================
    if (url.pathname === "/api/create" && request.method === "POST") {
      try {
        const body = await request.json();
        const { dates, booking, pin } = body;

        if (!Array.isArray(dates) || dates.length === 0 || dates.length > 60 || !booking) {
          return jsonResponse({ error: "Lista de datas inválida." }, 400);
        }
        if (typeof pin !== "string" || !/^\d{4,6}$/.test(pin.trim())) {
          return jsonResponse({ error: "O PIN deve conter de 4 a 6 dígitos numéricos." }, 400);
        }

        const [settingsRes, reservationsRes] = await Promise.all([
          fetch(`${DB_URL}/settings.json?auth=${env.FIREBASE_DB_SECRET}`),
          fetch(`${DB_URL}/reservations.json?auth=${env.FIREBASE_DB_SECRET}`)
        ]);
        const settings = (await settingsRes.json()) || {};
        const allReservations = (await reservationsRes.json()) || {};

        const isTablet = booking.deviceType === "tablet";
        const maxStock = isTablet
          ? (Number(settings.totalStockTablet) || 30)
          : (Number(settings.totalStockChromebook) || 50);

        const validatedDates = [];
        for (const d of dates) {
          const check = validateBookingPayload({ ...booking, date: d }, maxStock);
          if (!check.valid) return jsonResponse({ error: check.error }, 400);

          const avail = checkAvailabilityServer(allReservations, check.clean, maxStock);
          if (!avail.ok) {
            return jsonResponse({
              error: `Estoque insuficiente em ${d} (disponível: ${avail.available}).`
            }, 409);
          }
          validatedDates.push(check.clean);
        }

        const pinSalt = generateRandomSaltHex(16);
        const pinHash = await derivePinHashPBKDF2(pin.trim(), pinSalt);
        const groupId = validatedDates.length > 1 ? `group-${Date.now()}` : null;

        for (const cleanItem of validatedDates) {
          const publicPayload = { ...cleanItem, groupId };
          const pushRes = await fetch(`${DB_URL}/reservations.json?auth=${env.FIREBASE_DB_SECRET}`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(publicPayload)
          });
          const pushData = await pushRes.json();
          const newId = pushData.name;

          // Grava hash e salt exclusivamente no nó privado inacessível ao navegador
          await fetch(`${DB_URL}/reservation_secrets/${encodeURIComponent(newId)}.json?auth=${env.FIREBASE_DB_SECRET}`, {
            method: "PUT",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ pinHash, pinSalt })
          });

          await fetch(`${DB_URL}/history_logs/${encodeURIComponent(newId)}.json?auth=${env.FIREBASE_DB_SECRET}`, {
            method: "PUT",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              ...publicPayload,
              id: newId,
              status: "active",
              createdAt: new Date().toISOString()
            })
          });
        }

        return jsonResponse({ ok: true, createdCount: validatedDates.length });
      } catch (e) {
        return jsonResponse({ error: "Erro interno ao criar reserva." }, 500);
      }
    }

    // =======================================================================
    // ROTA B: VALIDAR PIN NO SERVIDOR (COM RATE LIMIT PERSISTENTE)
    // =======================================================================
    if (url.pathname === "/api/verify-pin" && request.method === "POST") {
      try {
        const { id, pin } = await request.json();
        if (!id || typeof id !== "string" || !pin) {
          return jsonResponse({ error: "Dados incompletos." }, 400);
        }

        const ipGlobalKey = `ip:${clientIp}`;
        const ipItemKey = `ip:${clientIp}:res:${id}`;

        const [globalRate, itemRate] = await Promise.all([
          checkRateLimitPersistent(ipGlobalKey),
          checkRateLimitPersistent(ipItemKey)
        ]);

        if (!globalRate.allowed || !itemRate.allowed) {
          const wait = Math.max(globalRate.remainingMin || 0, itemRate.remainingMin || 0);
          return jsonResponse({ error: `Muitas tentativas incorretas. Aguarde ${wait} minuto(s).` }, 429);
        }

        const [secretRes, publicRes] = await Promise.all([
          fetch(`${DB_URL}/reservation_secrets/${encodeURIComponent(id)}.json?auth=${env.FIREBASE_DB_SECRET}`),
          fetch(`${DB_URL}/reservations/${encodeURIComponent(id)}.json?auth=${env.FIREBASE_DB_SECRET}`)
        ]);
        const secret = await secretRes.json();
        const booking = await publicRes.json();
        if (!booking) return jsonResponse({ error: "Reserva não encontrada." }, 404);

        const isValid = await verifyPinAgainstSecret(secret || booking, String(pin).trim());
        if (!isValid) {
          await Promise.all([
            registerFailedAttemptPersistent(ipGlobalKey),
            registerFailedAttemptPersistent(ipItemKey)
          ]);
          return jsonResponse({ error: "PIN incorreto!" }, 403);
        }

        await clearRateLimitPersistent(ipItemKey);
        return jsonResponse({ ok: true });
      } catch (e) {
        return jsonResponse({ error: "Erro interno ao verificar PIN." }, 500);
      }
    }

    // =======================================================================
    // ROTA C: EDITAR RESERVA NO SERVIDOR (VALIDAÇÃO ESTRITA + ESTOQUE)
    // =======================================================================
    if (url.pathname === "/api/edit" && request.method === "POST") {
      try {
        const { id, pin, updates } = await request.json();
        if (!id || !pin || !updates) return jsonResponse({ error: "Dados incompletos." }, 400);

        const ipItemKey = `ip:${clientIp}:res:${id}`;
        const rate = await checkRateLimitPersistent(ipItemKey);
        if (!rate.allowed) {
          return jsonResponse({ error: `Bloqueado por excesso de tentativas. Aguarde ${rate.remainingMin} min.` }, 429);
        }

        const [secretRes, allRes, settingsRes] = await Promise.all([
          fetch(`${DB_URL}/reservation_secrets/${encodeURIComponent(id)}.json?auth=${env.FIREBASE_DB_SECRET}`),
          fetch(`${DB_URL}/reservations.json?auth=${env.FIREBASE_DB_SECRET}`),
          fetch(`${DB_URL}/settings.json?auth=${env.FIREBASE_DB_SECRET}`)
        ]);

        const secret = await secretRes.json();
        const allReservations = (await allRes.json()) || {};
        const settings = (await settingsRes.json()) || {};
        const existing = allReservations[id];
        if (!existing) return jsonResponse({ error: "Reserva não encontrada." }, 404);

        const isValid = await verifyPinAgainstSecret(secret || existing, String(pin).trim());
        if (!isValid) {
          await registerFailedAttemptPersistent(ipItemKey);
          return jsonResponse({ error: "PIN incorreto!" }, 403);
        }

        await clearRateLimitPersistent(ipItemKey);

        const isTablet = (existing.deviceType || "chromebook") === "tablet";
        const maxStock = isTablet
          ? (Number(settings.totalStockTablet) || 30)
          : (Number(settings.totalStockChromebook) || 50);

        const check = validateBookingPayload(
          { ...existing, ...updates, deviceType: existing.deviceType || "chromebook" },
          maxStock
        );
        if (!check.valid) return jsonResponse({ error: check.error }, 400);

        const avail = checkAvailabilityServer(allReservations, check.clean, maxStock, id);
        if (!avail.ok) {
          return jsonResponse({ error: `Estoque insuficiente neste horário (disponível: ${avail.available}).` }, 409);
        }

        const safePayload = {
          ...check.clean,
          groupId: existing.groupId || null
        };

        await fetch(`${DB_URL}/reservations/${encodeURIComponent(id)}.json?auth=${env.FIREBASE_DB_SECRET}`, {
          method: "PUT",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(safePayload)
        });

        await fetch(`${DB_URL}/history_logs/${encodeURIComponent(id)}.json?auth=${env.FIREBASE_DB_SECRET}`, {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ ...safePayload, id, status: "active", updatedAt: new Date().toISOString() })
        });

        return jsonResponse({ ok: true });
      } catch (e) {
        return jsonResponse({ error: "Erro ao atualizar reserva." }, 500);
      }
    }

    // =======================================================================
    // ROTA D: CANCELAR / EXCLUIR RESERVA NO SERVIDOR
    // =======================================================================
    if (url.pathname === "/api/delete" && request.method === "POST") {
      try {
        const { id, pin, scope } = await request.json();
        if (!id || !pin) return jsonResponse({ error: "Dados incompletos." }, 400);

        const ipItemKey = `ip:${clientIp}:res:${id}`;
        const rate = await checkRateLimitPersistent(ipItemKey);
        if (!rate.allowed) {
          return jsonResponse({ error: `Bloqueado por excesso de tentativas. Aguarde ${rate.remainingMin} min.` }, 429);
        }

        const [secretRes, allRes] = await Promise.all([
          fetch(`${DB_URL}/reservation_secrets/${encodeURIComponent(id)}.json?auth=${env.FIREBASE_DB_SECRET}`),
          fetch(`${DB_URL}/reservations.json?auth=${env.FIREBASE_DB_SECRET}`)
        ]);

        const secret = await secretRes.json();
        const allData = (await allRes.json()) || {};
        const target = allData[id];
        if (!target) return jsonResponse({ error: "Reserva não encontrada." }, 404);

        const isValid = await verifyPinAgainstSecret(secret || target, String(pin).trim());
        if (!isValid) {
          await registerFailedAttemptPersistent(ipItemKey);
          return jsonResponse({ error: "PIN incorreto!" }, 403);
        }

        await clearRateLimitPersistent(ipItemKey);

        let idsToDelete = [id];
        if (scope === "future" && target.groupId) {
          idsToDelete = Object.keys(allData).filter(
            k => allData[k].groupId === target.groupId && allData[k].date >= target.date
          );
        }

        for (const delId of idsToDelete) {
          const item = allData[delId];
          const { pinHash, pinSalt, pin: _p, ...safeLog } = item;
          await Promise.all([
            fetch(`${DB_URL}/history_logs/${encodeURIComponent(delId)}.json?auth=${env.FIREBASE_DB_SECRET}`, {
              method: "PATCH",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ ...safeLog, id: delId, status: "deleted", deletedAt: new Date().toISOString() })
            }),
            fetch(`${DB_URL}/reservations/${encodeURIComponent(delId)}.json?auth=${env.FIREBASE_DB_SECRET}`, {
              method: "DELETE"
            }),
            fetch(`${DB_URL}/reservation_secrets/${encodeURIComponent(delId)}.json?auth=${env.FIREBASE_DB_SECRET}`, {
              method: "DELETE"
            })
          ]);
        }

        return jsonResponse({ ok: true, deletedCount: idsToDelete.length });
      } catch (e) {
        return jsonResponse({ error: "Erro ao cancelar reserva." }, 500);
      }
    }

    // =======================================================================
    // ARQUIVOS ESTÁTICOS + INJEÇÃO DE NONCE NA CSP PARA HTML
    // =======================================================================
    const assetResponse = await env.ASSETS.fetch(request);
    const contentType = assetResponse.headers.get("Content-Type") || "";

    if (contentType.includes("text/html")) {
      const nonce = crypto.randomUUID().replace(/-/g, "");
      const secHeaders = buildSecurityHeaders(nonce);
      const newHeaders = new Headers(assetResponse.headers);
      Object.entries(secHeaders).forEach(([k, v]) => newHeaders.set(k, v));

      // Injeta nonce nas tags <script> para eliminar 'unsafe-inline'
      const rewriter = new HTMLRewriter().on("script", {
        element(el) {
          el.setAttribute("nonce", nonce);
        }
      });

      const transformed = rewriter.transform(assetResponse);
      return new Response(transformed.body, {
        status: assetResponse.status,
        statusText: assetResponse.statusText,
        headers: newHeaders
      });
    }

    const newHeaders = new Headers(assetResponse.headers);
    Object.entries(buildSecurityHeaders()).forEach(([k, v]) => newHeaders.set(k, v));
    return new Response(assetResponse.body, {
      status: assetResponse.status,
      statusText: assetResponse.statusText,
      headers: newHeaders
    });
  }
};
