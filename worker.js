const DB_URL = "https://agendamento-chromebook-d98f2-default-rtdb.firebaseio.com";

// Controle em memória de tentativas de PIN por IP + Reserva (anti força bruta)
const pinAttempts = new Map();
const MAX_ATTEMPTS = 5;
const LOCKOUT_MS = 10 * 60 * 1000; // 10 minutos

const SECURITY_HEADERS = {
  "X-Frame-Options": "DENY",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
  "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
  "Content-Security-Policy": [
    "default-src 'self'",
    "script-src 'self' 'unsafe-inline' https://cdn.tailwindcss.com https://cdnjs.cloudflare.com https://cdn.jsdelivr.net https://www.gstatic.com https://*.firebaseio.com",
    "style-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com",
    "font-src 'self' https://cdnjs.cloudflare.com data:",
    "img-src 'self' data: https:",
    "connect-src 'self' https://*.googleapis.com https://*.firebaseio.com wss://*.firebaseio.com https://identitytoolkit.googleapis.com https://securetoken.googleapis.com",
    "frame-src 'self' https://*.firebaseapp.com"
  ].join("; ")
};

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

async function verifyPinServer(booking, pin) {
  if (!pin || !booking) return false;
  if (booking.pinSalt && booking.pinHash) {
    const derived = await derivePinHashPBKDF2(pin, booking.pinSalt);
    return derived === booking.pinHash;
  }
  if (booking.pinHash) {
    return (await legacySha256(pin)) === booking.pinHash;
  }
  return booking.pin === pin;
}

function checkRateLimit(key) {
  const now = Date.now();
  const record = pinAttempts.get(key);
  if (!record) return { allowed: true };
  if (now - record.firstAttempt > LOCKOUT_MS) {
    pinAttempts.delete(key);
    return { allowed: true };
  }
  if (record.count >= MAX_ATTEMPTS) {
    const remainingMin = Math.ceil((LOCKOUT_MS - (now - record.firstAttempt)) / 60000);
    return { allowed: false, remainingMin };
  }
  return { allowed: true };
}

function registerFailedAttempt(key) {
  const now = Date.now();
  const record = pinAttempts.get(key);
  if (!record || now - record.firstAttempt > LOCKOUT_MS) {
    pinAttempts.set(key, { count: 1, firstAttempt: now });
  } else {
    record.count += 1;
  }
}

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=UTF-8",
      ...SECURITY_HEADERS
    }
  });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const clientIp = request.headers.get("CF-Connecting-IP") || "unknown";

    // =========================================================================
    // ROTA 1: VALIDAR PIN NO SERVIDOR (Para liberar edição ou exclusão)
    // =========================================================================
    if (url.pathname === "/api/verify-pin" && request.method === "POST") {
      try {
        const { id, pin } = await request.json();
        if (!id || !pin) return jsonResponse({ error: "Dados incompletos." }, 400);

        const rateKey = `${clientIp}:${id}`;
        const rate = checkRateLimit(rateKey);
        if (!rate.allowed) {
          return jsonResponse({ error: `Muitas tentativas incorretas. Aguarde ${rate.remainingMin} minuto(s).` }, 429);
        }

        const res = await fetch(`${DB_URL}/reservations/${encodeURIComponent(id)}.json?auth=${env.FIREBASE_DB_SECRET}`);
        const booking = await res.json();
        if (!booking) return jsonResponse({ error: "Reserva não encontrada." }, 404);

        const isValid = await verifyPinServer(booking, String(pin).trim());
        if (!isValid) {
          registerFailedAttempt(rateKey);
          return jsonResponse({ error: "PIN incorreto!" }, 403);
        }

        pinAttempts.delete(rateKey);
        return jsonResponse({ ok: true });
      } catch (e) {
        return jsonResponse({ error: "Erro interno ao verificar PIN." }, 500);
      }
    }

    // =========================================================================
    // ROTA 2: EDITAR RESERVA COM VALIDAÇÃO DE PIN NO SERVIDOR
    // =========================================================================
    if (url.pathname === "/api/edit" && request.method === "POST") {
      try {
        const { id, pin, updates } = await request.json();
        if (!id || !pin || !updates) return jsonResponse({ error: "Dados incompletos." }, 400);

        const rateKey = `${clientIp}:${id}`;
        const rate = checkRateLimit(rateKey);
        if (!rate.allowed) {
          return jsonResponse({ error: `Bloqueado por excesso de tentativas. Aguarde ${rate.remainingMin} min.` }, 429);
        }

        const res = await fetch(`${DB_URL}/reservations/${encodeURIComponent(id)}.json?auth=${env.FIREBASE_DB_SECRET}`);
        const existing = await res.json();
        if (!existing) return jsonResponse({ error: "Reserva não encontrada." }, 404);

        const isValid = await verifyPinServer(existing, String(pin).trim());
        if (!isValid) {
          registerFailedAttempt(rateKey);
          return jsonResponse({ error: "PIN incorreto!" }, 403);
        }

        pinAttempts.delete(rateKey);

        // Mantém o pinHash e pinSalt originais intocados no servidor
        const safePayload = {
          professor: String(updates.professor || existing.professor).trim(),
          sala: String(updates.sala || existing.sala).trim(),
          turma: String(updates.turma || existing.turma).trim(),
          date: String(updates.date || existing.date),
          startTime: String(updates.startTime || existing.startTime),
          endTime: String(updates.endTime || existing.endTime),
          quantity: parseInt(updates.quantity, 10) || existing.quantity,
          pinHash: existing.pinHash,
          pinSalt: existing.pinSalt || "",
          groupId: existing.groupId || null,
          deviceType: existing.deviceType || "chromebook"
        };

        await fetch(`${DB_URL}/reservations/${encodeURIComponent(id)}.json?auth=${env.FIREBASE_DB_SECRET}`, {
          method: "PUT",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(safePayload)
        });

        const { pinHash, pinSalt, ...historySafe } = safePayload;
        await fetch(`${DB_URL}/history_logs/${encodeURIComponent(id)}.json?auth=${env.FIREBASE_DB_SECRET}`, {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ ...historySafe, id, status: "active", updatedAt: new Date().toISOString() })
        });

        return jsonResponse({ ok: true });
      } catch (e) {
        return jsonResponse({ error: "Erro ao atualizar reserva." }, 500);
      }
    }

    // =========================================================================
    // ROTA 3: CANCELAR / EXCLUIR RESERVA COM VALIDAÇÃO DE PIN NO SERVIDOR
    // =========================================================================
    if (url.pathname === "/api/delete" && request.method === "POST") {
      try {
        const { id, pin, scope } = await request.json();
        if (!id || !pin) return jsonResponse({ error: "Dados incompletos." }, 400);

        const rateKey = `${clientIp}:${id}`;
        const rate = checkRateLimit(rateKey);
        if (!rate.allowed) {
          return jsonResponse({ error: `Bloqueado por excesso de tentativas. Aguarde ${rate.remainingMin} min.` }, 429);
        }

        const allRes = await fetch(`${DB_URL}/reservations.json?auth=${env.FIREBASE_DB_SECRET}`);
        const allData = (await allRes.json()) || {};
        const target = allData[id];
        if (!target) return jsonResponse({ error: "Reserva não encontrada." }, 404);

        const isValid = await verifyPinServer(target, String(pin).trim());
        if (!isValid) {
          registerFailedAttempt(rateKey);
          return jsonResponse({ error: "PIN incorreto!" }, 403);
        }

        pinAttempts.delete(rateKey);

        let idsToDelete = [id];
        if (scope === "future" && target.groupId) {
          idsToDelete = Object.keys(allData).filter(
            k => allData[k].groupId === target.groupId && allData[k].date >= target.date
          );
        }

        for (const delId of idsToDelete) {
          const item = allData[delId];
          const { pinHash, pinSalt, pin: _p, ...safeLog } = item;
          await fetch(`${DB_URL}/history_logs/${encodeURIComponent(delId)}.json?auth=${env.FIREBASE_DB_SECRET}`, {
            method: "PATCH",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ ...safeLog, id: delId, status: "deleted", deletedAt: new Date().toISOString() })
          });
          await fetch(`${DB_URL}/reservations/${encodeURIComponent(delId)}.json?auth=${env.FIREBASE_DB_SECRET}`, {
            method: "DELETE"
          });
        }

        return jsonResponse({ ok: true, deletedCount: idsToDelete.length });
      } catch (e) {
        return jsonResponse({ error: "Erro ao cancelar reserva." }, 500);
      }
    }

    // =========================================================================
    // ARQUIVOS ESTÁTICOS (index.html, firebase-config.js) COM HEADERS SEGUROS
    // =========================================================================
    const assetResponse = await env.ASSETS.fetch(request);
    const newHeaders = new Headers(assetResponse.headers);
    Object.entries(SECURITY_HEADERS).forEach(([k, v]) => newHeaders.set(k, v));

    return new Response(assetResponse.body, {
      status: assetResponse.status,
      statusText: assetResponse.statusText,
      headers: newHeaders
    });
  }
};
