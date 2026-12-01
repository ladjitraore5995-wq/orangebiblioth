var __defProp = Object.defineProperty;
var __name = (target, value) => __defProp(target, "name", { value, configurable: true });

var CONFIG = {
  FIREBASE_PROJECT_ID: "lt-coaching",
  JWKS_URL: "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com",
  JWKS_CACHE_DURATION: 6 * 60 * 60 * 1e3,
  ACCESS_DURATION_MONTHS: 9,
  MAX_DOCUMENTS: 50,
  MAX_FILE_SIZE: 100 * 1024 * 1024,
  PDF_MIME_TYPE: "application/pdf",
  VAT_DIVISOR: 1.18,
  AUTHOR_SHARE_RATE: 0.70,
  ADMIN_EMAILS: [
    "ladjitraore5995@gmail.com",
    "fatmariamtraore95@gmail.com"
  ]
};

var cachedJwks = null;
var cachedJwksTime = 0;
var schemaInitialized = false;
var payoutsSchemaInitialized = false;
var encoder = new TextEncoder();
var decoder = new TextDecoder();

// Autorise toutes les origines (*) et les en-têtes de cache pour éviter les blocages CORS
function getCorsHeaders(request) {
  return {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS, PUT, DELETE",
    "Access-Control-Allow-Headers": "Content-Type, Authorization, x-server-key, Cache-Control, Pragma",
    "Access-Control-Max-Age": "86400"
  };
}
__name(getCorsHeaders, "getCorsHeaders");

function handleOptions(request) {
  return new Response(null, {
    status: 204,
    headers: getCorsHeaders(request)
  });
}
__name(handleOptions, "handleOptions");

function json(request, data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { ...getCorsHeaders(request), "Content-Type": "application/json" }
  });
}
__name(json, "json");

function success(request, data = {}) { return json(request, data, 200); }
__name(success, "success");

function created(request, data = {}) { return json(request, data, 201); }
__name(created, "created");

function badRequest(request, message) { return json(request, { success: false, error: message }, 400); }
__name(badRequest, "badRequest");

function unauthorized(request, message) { return json(request, { success: false, error: message }, 401); }
__name(unauthorized, "unauthorized");

function forbidden(request, message) { return json(request, { success: false, error: message }, 403); }
__name(forbidden, "forbidden");

function notFound(request, message) { return json(request, { success: false, error: message }, 404); }
__name(notFound, "notFound");

function serverError(request, error) {
  console.error(error);
  return json(request, { success: false, error: error.message }, 500);
}
__name(serverError, "serverError");

function authError(message) {
  const err = new Error(message);
  err.isAuthError = true;
  return err;
}
__name(authError, "authError");

function isAdminEmail(email) {
  if (!email) return false;
  const normalized = String(email).toLowerCase().trim();
  return CONFIG.ADMIN_EMAILS.some((adminEmail) => adminEmail.toLowerCase().trim() === normalized);
}
__name(isAdminEmail, "isAdminEmail");

// Détecte le préfixe /w5 (même si une règle Cloudflare le retire avant d'atteindre le Worker)
function getBasePath(url) {
  if (url.pathname.startsWith("/w5")) return "/w5";
  if (url.hostname === "www.ika-book.com" || url.hostname === "ika-book.com") return "/w5";
  return "";
}
__name(getBasePath, "getBasePath");

// Calcule exactement 70 % du prix hors taxes (HT) avec TVA de 18 %
function calculateAuthorRevenue(rawPrice) {
  const priceTTC = Number(String(rawPrice || 0).replace(/[^0-9]/g, "")) || 0;
  if (priceTTC <= 0) return 0;
  return Math.round((priceTTC / CONFIG.VAT_DIVISOR) * CONFIG.AUTHOR_SHARE_RATE);
}
__name(calculateAuthorRevenue, "calculateAuthorRevenue");

function base64UrlDecode(str) {
  let padded = str.replace(/-/g, "+").replace(/_/g, "/");
  while (padded.length % 4) padded += "=";
  return atob(padded);
}
__name(base64UrlDecode, "base64UrlDecode");

function toBase64(bytes) { return btoa(String.fromCharCode(...bytes)); }
__name(toBase64, "toBase64");

function fromBase64(base64) { return Uint8Array.from(atob(base64), (c) => c.charCodeAt(0)); }
__name(fromBase64, "fromBase64");

function generateDocumentId() { return `doc_${Date.now()}_${crypto.randomUUID()}`; }
__name(generateDocumentId, "generateDocumentId");

function generateFileName(documentId) { return `${documentId}.pdf`; }
__name(generateFileName, "generateFileName");

function addMonths(months) {
  const date = new Date();
  date.setMonth(date.getMonth() + months);
  return date.toISOString();
}
__name(addMonths, "addMonths");

function isPdf(file) {
  return file.type === CONFIG.PDF_MIME_TYPE || (file.name && file.name.toLowerCase().endsWith(".pdf"));
}
__name(isPdf, "isPdf");

function isValidFileSize(file) { return file.size <= CONFIG.MAX_FILE_SIZE; }
__name(isValidFileSize, "isValidFileSize");

// Calcule les clés de période quotidienne (YYYY-MM-DD) et mensuelle (YYYY-MM-16)
function getPayoutPeriodKeys(isoDateStr) {
  const d = new Date(isoDateStr || Date.now());
  const validDate = isNaN(d.getTime()) ? new Date() : d;

  const year = validDate.getUTCFullYear();
  const month = validDate.getUTCMonth();
  const day = validDate.getUTCDate();

  const dailyKey = `${year}-${String(month + 1).padStart(2, "0")}-${String(day).padStart(2, "0")}`;

  // Cycle arrêté le 15 à 23h59 UTC -> virement le 16 du mois courant (si jour <= 15) ou du mois suivant (si jour >= 16)
  const payoutDate = day >= 16
    ? new Date(Date.UTC(year, month + 1, 16))
    : new Date(Date.UTC(year, month, 16));

  const monthlyKey = `${payoutDate.getUTCFullYear()}-${String(payoutDate.getUTCMonth() + 1).padStart(2, "0")}-16`;
  return { dailyKey, monthlyKey };
}
__name(getPayoutPeriodKeys, "getPayoutPeriodKeys");

// Migration automatique douce des colonnes d'extrait et de date de publication dans D1
async function ensureDocumentsSchema(env) {
  if (schemaInitialized) return;
  try {
    const { results } = await env.DB.prepare(`PRAGMA table_info(documents)`).all();
    const existingCols = new Set((results || []).map((col) => col.name));

    if (!existingCols.has("previewFileName")) {
      await env.DB.prepare(`ALTER TABLE documents ADD COLUMN previewFileName TEXT`).run();
    }
    if (!existingCols.has("totalPages")) {
      await env.DB.prepare(`ALTER TABLE documents ADD COLUMN totalPages INTEGER DEFAULT 0`).run();
    }
    if (!existingCols.has("previewPages")) {
      await env.DB.prepare(`ALTER TABLE documents ADD COLUMN previewPages INTEGER DEFAULT 0`).run();
    }
    if (!existingCols.has("publicationDate")) {
      await env.DB.prepare(`ALTER TABLE documents ADD COLUMN publicationDate TEXT`).run();
    }
    schemaInitialized = true;
  } catch (err) {
    console.warn("Vérification du schéma documents ignorée :", err.message);
  }
}
__name(ensureDocumentsSchema, "ensureDocumentsSchema");

// Enregistre ou incrémente une vente dans la table payouts (daily et monthly)
async function upsertPayoutLine(env, { periodType, periodKey, authorName, authorPhone, operator, amount, updatedAt }) {
  await env.DB.prepare(
    `INSERT INTO payouts (period_type, period_key, author_name, author_phone, operator, sales_count, total_amount, updated_at)
     VALUES (?, ?, ?, ?, ?, 1, ?, ?)
     ON CONFLICT(period_type, period_key, author_phone) DO UPDATE SET
       author_name = COALESCE(NULLIF(excluded.author_name, ''), payouts.author_name),
       operator = COALESCE(NULLIF(excluded.operator, ''), payouts.operator),
       sales_count = payouts.sales_count + 1,
       total_amount = payouts.total_amount + excluded.total_amount,
       updated_at = excluded.updated_at`
  ).bind(
    periodType,
    periodKey,
    authorName || "Auteur",
    authorPhone || "Non renseigné",
    operator || "-",
    amount,
    updatedAt
  ).run();
}
__name(upsertPayoutLine, "upsertPayoutLine");

// Initialise la table payouts dans D1 et synchronise l'historique si elle est vide
async function ensurePayoutsSchema(env) {
  if (payoutsSchemaInitialized) return;
  try {
    await env.DB.prepare(
      `CREATE TABLE IF NOT EXISTS payouts (
        period_type TEXT NOT NULL,
        period_key TEXT NOT NULL,
        author_name TEXT,
        author_phone TEXT NOT NULL,
        operator TEXT,
        sales_count INTEGER DEFAULT 0,
        total_amount INTEGER DEFAULT 0,
        updated_at TEXT,
        PRIMARY KEY (period_type, period_key, author_phone)
      )`
    ).run();

    const countRow = await env.DB.prepare(`SELECT COUNT(*) AS cnt FROM payouts`).first();
    if (!countRow || Number(countRow.cnt) === 0) {
      const { results: docs } = await env.DB.prepare(
        `SELECT id, author, brutPrice, price, secretAuthorPhone, secretMobileMoneyOperator, userId FROM documents`
      ).all();
      const docMap = (docs || []).reduce((acc, d) => { acc[d.id] = d; return acc; }, {});

      const { results: allPaniers } = await env.DB.prepare(`SELECT achats FROM paniers`).all();
      for (const panier of allPaniers || []) {
        if (!panier.achats) continue;
        const achats = typeof panier.achats === "string" ? JSON.parse(panier.achats) : panier.achats;
        for (const [docId, data] of Object.entries(achats)) {
          const doc = docMap[docId];
          if (!doc) continue;
          const partAuteur = calculateAuthorRevenue(doc.brutPrice || doc.price);
          if (partAuteur <= 0) continue;

          const purchaseDate = data.purchaseDate || new Date().toISOString();
          const { dailyKey, monthlyKey } = getPayoutPeriodKeys(purchaseDate);
          const phoneKey = doc.secretAuthorPhone || doc.userId || "Non renseigné";

          await upsertPayoutLine(env, {
            periodType: "daily",
            periodKey: dailyKey,
            authorName: doc.author,
            authorPhone: phoneKey,
            operator: doc.secretMobileMoneyOperator,
            amount: partAuteur,
            updatedAt: purchaseDate
          });
          await upsertPayoutLine(env, {
            periodType: "monthly",
            periodKey: monthlyKey,
            authorName: doc.author,
            authorPhone: phoneKey,
            operator: doc.secretMobileMoneyOperator,
            amount: partAuteur,
            updatedAt: purchaseDate
          });
        }
      }
    }

    payoutsSchemaInitialized = true;
  } catch (err) {
    console.warn("Vérification du schéma payouts ignorée :", err.message);
  }
}
__name(ensurePayoutsSchema, "ensurePayoutsSchema");

async function getMasterKey(secretKey) {
  const hash = await crypto.subtle.digest("SHA-256", encoder.encode(secretKey));
  return crypto.subtle.importKey("raw", hash, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}
__name(getMasterKey, "getMasterKey");

async function encryptDocumentKey(documentKey, secretKey) {
  const masterKey = await getMasterKey(secretKey);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encrypted = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, masterKey, encoder.encode(documentKey));
  const combined = new Uint8Array(iv.length + encrypted.byteLength);
  combined.set(iv);
  combined.set(new Uint8Array(encrypted), iv.length);
  return toBase64(combined);
}
__name(encryptDocumentKey, "encryptDocumentKey");

async function decryptDocumentKey(encryptedKey, secretKey) {
  const masterKey = await getMasterKey(secretKey);
  const combined = fromBase64(encryptedKey);
  const iv = combined.slice(0, 12);
  const data = combined.slice(12);
  const decrypted = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, masterKey, data);
  return decoder.decode(decrypted);
}
__name(decryptDocumentKey, "decryptDocumentKey");

async function getJwks() {
  const now = Date.now();
  if (!cachedJwks || now - cachedJwksTime > CONFIG.JWKS_CACHE_DURATION) {
    const response = await fetch(CONFIG.JWKS_URL);
    if (!response.ok) throw new Error("Impossible de récupérer les clés Firebase.");
    cachedJwks = await response.json();
    cachedJwksTime = now;
  }
  return cachedJwks;
}
__name(getJwks, "getJwks");

async function verifyFirebaseToken(request) {
  const authorization = request.headers.get("Authorization");
  if (!authorization || !authorization.startsWith("Bearer ")) {
    throw authError("Token d'authentification manquant ou mal formaté.");
  }
  const token = authorization.substring(7).trim();
  if (!token || token === "null" || token === "undefined") {
    throw authError("Token vide.");
  }

  const parts = token.split(".");
  if (parts.length !== 3) throw authError("JWT mal formaté.");

  const header = JSON.parse(base64UrlDecode(parts[0]));
  const payload = JSON.parse(base64UrlDecode(parts[1]));
  const now = Math.floor(Date.now() / 1000);

  if (payload.exp < now) throw authError("Token expiré.");
  if (payload.aud !== CONFIG.FIREBASE_PROJECT_ID) throw authError("Audience invalide.");

  const jwks = await getJwks();
  const jwk = jwks.keys.find((key) => key.kid === header.kid);
  if (!jwk) throw authError("Clé publique introuvable.");

  const publicKey = await crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
  const valid = await crypto.subtle.verify(
    "RSASSA-PKCS1-v1_5",
    publicKey,
    Uint8Array.from(base64UrlDecode(parts[2]), (c) => c.charCodeAt(0)),
    encoder.encode(`${parts[0]}.${parts[1]}`)
  );

  if (!valid) throw authError("Signature invalide.");
  return { uid: payload.user_id || payload.sub, email: payload.email, payload };
}
__name(verifyFirebaseToken, "verifyFirebaseToken");

// Catalogue public : inclut les métadonnées et URLs d'extrait gratuit avec préfixe /w5
async function getDocumentsHandler(request, env) {
  try {
    await ensureDocumentsSchema(env);
    const { results } = await env.DB.prepare(
      `SELECT id, title, author, type, price, brutPrice, fileName, previewFileName, totalPages, previewPages, publicationDate, dateCreation
       FROM documents ORDER BY dateCreation DESC LIMIT ?`
    ).bind(CONFIG.MAX_DOCUMENTS).all();

    const url = new URL(request.url);
    const origin = url.origin;
    const basePath = getBasePath(url);

    const response = results.map((doc) => {
      const normalizedType = String(doc.type || "").trim().toLowerCase();
      const isPaid = normalizedType === "payant";
      const hasPreview = isPaid && Boolean(doc.previewFileName) && Number(doc.previewPages) !== 0;

      return {
        ...doc,
        type: normalizedType || "gratuit",
        downloadUrl: `${origin}${basePath}/api/download/${doc.fileName}`,
        previewUrl: hasPreview ? `${origin}${basePath}/api/preview/${encodeURIComponent(doc.id)}` : null,
        hasPreview,
        previewPages: isPaid
          ? (doc.previewPages !== null && doc.previewPages !== undefined ? Number(doc.previewPages) : (hasPreview ? 1 : 0))
          : 0,
        totalPages: doc.totalPages ? Number(doc.totalPages) : null
      };
    });
    return success(request, response);
  } catch (error) {
    return serverError(request, error);
  }
}
__name(getDocumentsHandler, "getDocumentsHandler");

// Archivage : sauvegarde le PDF complet chiffré + l'extrait gratuit non chiffré
async function uploadHandler(request, env) {
  try {
    const user = await verifyFirebaseToken(request);
    await ensureDocumentsSchema(env);

    const formData = await request.formData();
    const file = formData.get("file");

    if (!file) return badRequest(request, "Fichier manquant.");
    if (!isPdf(file)) return badRequest(request, "Seuls les PDF sont autorisés.");
    if (!isValidFileSize(file)) return badRequest(request, "Le fichier est trop volumineux.");

    const documentKey = formData.get("documentKey");
    if (!documentKey) return badRequest(request, "Clé du document manquante.");

    const accessType = String(formData.get("type") || "gratuit").trim().toLowerCase();
    const publicationDate = formData.get("publicationDate") || formData.get("date") || null;
    const documentId = generateDocumentId();
    const fileName = generateFileName(documentId);

    // 1. Stockage du fichier complet chiffré dans R2
    await env.MON_BUCKET.put(fileName, await file.arrayBuffer(), {
      httpMetadata: { contentType: file.type || CONFIG.PDF_MIME_TYPE }
    });

    // 2. Stockage de l'extrait gratuit (non chiffré) pour les documents payants
    let previewFileName = null;
    const previewFile = formData.get("previewFile");
    const totalPages = parseInt(formData.get("totalPages") || "0", 10) || 0;
    const requestedPreviewPages = parseInt(formData.get("previewPages") || "0", 10) || 0;
    const previewPages = accessType === "payant" ? requestedPreviewPages : 0;

    if (accessType === "payant" && previewFile && typeof previewFile === "object" && previewFile.size > 0) {
      if (!isPdf(previewFile)) return badRequest(request, "Le fichier d'aperçu doit être un PDF.");
      if (!isValidFileSize(previewFile)) return badRequest(request, "Le fichier d'aperçu est trop volumineux.");

      previewFileName = `preview_${fileName}`;
      await env.MON_BUCKET.put(previewFileName, await previewFile.arrayBuffer(), {
        httpMetadata: { contentType: CONFIG.PDF_MIME_TYPE }
      });
    }

    const encryptedKey = await encryptDocumentKey(documentKey, env.APP_SECRET_KEY);

    await env.DB.prepare(
      `INSERT INTO documents (
        id, title, author, type, price, brutPrice, fileName,
        secretAuthorPhone, secretMobileMoneyOperator, dateCreation, encryptedKey, userId,
        previewFileName, totalPages, previewPages, publicationDate
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).bind(
      documentId,
      formData.get("title"),
      formData.get("author"),
      accessType,
      formData.get("price"),
      formData.get("brutPrice"),
      fileName,
      formData.get("phone"),
      formData.get("operator"),
      new Date().toISOString(),
      encryptedKey,
      user.uid,
      previewFileName,
      totalPages,
      previewPages,
      publicationDate
    ).run();

    return created(request, {
      success: true,
      id: documentId,
      hasPreview: Boolean(previewFileName)
    });
  } catch (error) {
    if (error.isAuthError) return unauthorized(request, error.message);
    return serverError(request, error);
  }
}
__name(uploadHandler, "uploadHandler");

// Téléchargement public du fichier binaire (chiffré) depuis R2
async function downloadHandler(request, env, fileName) {
  try {
    if (!fileName || !fileName.endsWith(".pdf")) return badRequest(request, "Nom de fichier invalide.");
    const object = await env.MON_BUCKET.get(fileName);
    if (!object) return notFound(request, "Document introuvable.");

    const headers = new Headers(getCorsHeaders(request));
    object.writeHttpMetadata(headers);
    headers.set("Content-Type", object.httpMetadata?.contentType || CONFIG.PDF_MIME_TYPE);
    headers.set("Cache-Control", "public,max-age=86400");
    headers.set("Accept-Ranges", "bytes");
    return new Response(object.body, { status: 200, headers });
  } catch (error) {
    return serverError(request, error);
  }
}
__name(downloadHandler, "downloadHandler");

// Lecture publique de l'extrait gratuit d'un document payant (sans connexion requise)
async function previewHandler(request, env, rawDocId) {
  try {
    const docId = decodeURIComponent(rawDocId || "").trim();
    if (!docId) return badRequest(request, "Identifiant du document manquant.");

    await ensureDocumentsSchema(env);
    const doc = await env.DB.prepare(
      `SELECT id, type, previewFileName, previewPages FROM documents WHERE id = ?`
    ).bind(docId).first();

    if (!doc) return notFound(request, "Document introuvable.");
    if (String(doc.type || "").trim().toLowerCase() !== "payant") {
      return badRequest(request, "Ce document est gratuit : vous pouvez le lire intégralement.");
    }
    if (Number(doc.previewPages) === 0 && !doc.previewFileName) {
      return notFound(request, "Aucun extrait gratuit n'est disponible pour ce document.");
    }

    const candidateKey = doc.previewFileName || `preview_${doc.id}.pdf`;
    const object = await env.MON_BUCKET.get(candidateKey);
    if (!object) {
      return notFound(request, "Aucun extrait gratuit n'est disponible pour ce document.");
    }

    const headers = new Headers(getCorsHeaders(request));
    object.writeHttpMetadata(headers);
    headers.set("Content-Type", object.httpMetadata?.contentType || CONFIG.PDF_MIME_TYPE);
    headers.set("Cache-Control", "public,max-age=86400");
    headers.set("Accept-Ranges", "bytes");
    return new Response(object.body, { status: 200, headers });
  } catch (error) {
    return serverError(request, error);
  }
}
__name(previewHandler, "previewHandler");

async function getPanierHandler(request, env) {
  try {
    const user = await verifyFirebaseToken(request);
    const result = await env.DB.prepare(`SELECT achats FROM paniers WHERE userId = ?`).bind(user.uid).first();
    const achats = result?.achats ? JSON.parse(result.achats) : {};
    return success(request, { achats });
  } catch (error) {
    if (error.isAuthError) return unauthorized(request, error.message);
    return serverError(request, error);
  }
}
__name(getPanierHandler, "getPanierHandler");

async function initiatePdfPaymentHandler(request, env) {
  try {
    const user = await verifyFirebaseToken(request);
    const body = await request.json();
    const docId = body.docId;
    if (!docId) return badRequest(request, "docId manquant.");

    const doc = await env.DB.prepare(`SELECT * FROM documents WHERE id = ?`).bind(docId).first();
    if (!doc) return notFound(request, "Document introuvable.");
    if (String(doc.type || "").trim().toLowerCase() !== "payant") {
      return badRequest(request, "Ce document n'est pas payant.");
    }

    const price = Number(String(doc.brutPrice || doc.price).replace(/[^0-9]/g, ""));
    if (isNaN(price) || price <= 0) return badRequest(request, "Prix du document invalide.");

    const expressCheckoutUrl = "https://api.ika-book.com/creer-paiement-pdf";
    const payloadMetadata = { docId: String(docId), userId: String(user.uid), type: "pdf" };

    const expressResponse = await fetch(expressCheckoutUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        montant: price,
        description: `Achat PDF: ${(doc.title || docId).substring(0, 40)}`,
        nomClient: user.email || user.uid,
        userId: user.uid,
        metadata: payloadMetadata
      })
    });

    if (!expressResponse.ok) throw new Error("Impossible de générer le lien de paiement avec le prestataire.");
    const expressData = await expressResponse.json();
    return success(request, { success: true, invoice_url: expressData.invoice_url, token: expressData.token });
  } catch (error) {
    if (error.isAuthError) return unauthorized(request, error.message);
    return serverError(request, error);
  }
}
__name(initiatePdfPaymentHandler, "initiatePdfPaymentHandler");

async function s2sPdfWebhookHandler(request, env) {
  try {
    if (request.headers.get("x-server-key") !== env.S2S_SECRET_KEY) {
      return json(request, { error: "Accès S2S non autorisé" }, 401);
    }

    const rawBodyText = await request.text();
    const body = JSON.parse(rawBodyText);
    const { token, invoice_url } = body;
    let metadata = typeof body.metadata === "string" ? JSON.parse(body.metadata) : body.metadata;

    if (!metadata || !metadata.docId || !metadata.userId) return json(request, { error: "Métadonnées invalides" }, 400);
    const transactionToken = token || `s2s_fallback_${Date.now()}`;
    const purchaseDate = new Date().toISOString();

    const result = await env.DB.prepare(`SELECT achats FROM paniers WHERE userId = ?`).bind(metadata.userId).first();
    const achats = result?.achats ? JSON.parse(result.achats) : {};
    achats[metadata.docId] = {
      purchaseDate,
      expiresAt: addMonths(CONFIG.ACCESS_DURATION_MONTHS),
      paymentMethod: "paydunya",
      token_transaction: transactionToken,
      receipt_url: invoice_url || ""
    };

    await env.DB.prepare(
      `INSERT INTO paniers (userId, achats) VALUES (?, ?) ON CONFLICT(userId) DO UPDATE SET achats = excluded.achats`
    ).bind(metadata.userId, JSON.stringify(achats)).run();

    await env.DB.prepare(
      `INSERT INTO payments (token, status, invoice_url, raw_data) VALUES (?, ?, ?, ?)
       ON CONFLICT(token) DO UPDATE SET status = excluded.status, invoice_url = excluded.invoice_url, raw_data = excluded.raw_data`
    ).bind(transactionToken, "completed", invoice_url || "", rawBodyText).run();

    // Mise à jour en temps réel des reversements (quotidien + mensuel)
    try {
      await ensurePayoutsSchema(env);
      const doc = await env.DB.prepare(
        `SELECT author, brutPrice, price, secretAuthorPhone, secretMobileMoneyOperator, userId FROM documents WHERE id = ?`
      ).bind(metadata.docId).first();

      if (doc) {
        const partAuteur = calculateAuthorRevenue(doc.brutPrice || doc.price);
        if (partAuteur > 0) {
          const { dailyKey, monthlyKey } = getPayoutPeriodKeys(purchaseDate);
          const phoneKey = doc.secretAuthorPhone || doc.userId || "Non renseigné";

          await upsertPayoutLine(env, {
            periodType: "daily",
            periodKey: dailyKey,
            authorName: doc.author,
            authorPhone: phoneKey,
            operator: doc.secretMobileMoneyOperator,
            amount: partAuteur,
            updatedAt: purchaseDate
          });
          await upsertPayoutLine(env, {
            periodType: "monthly",
            periodKey: monthlyKey,
            authorName: doc.author,
            authorPhone: phoneKey,
            operator: doc.secretMobileMoneyOperator,
            amount: partAuteur,
            updatedAt: purchaseDate
          });
        }
      }
    } catch (payoutErr) {
      console.error("Erreur mise à jour payouts S2S :", payoutErr);
    }

    return success(request, { success: true, message: "Accès accordé" });
  } catch (error) {
    return serverError(request, error);
  }
}
__name(s2sPdfWebhookHandler, "s2sPdfWebhookHandler");

// Récupération de la clé AES : publique pour les documents gratuits, protégée pour les payants
async function getDocumentKeyHandler(request, env, rawDocId) {
  try {
    const docId = decodeURIComponent(rawDocId || "").trim();
    if (!docId) return badRequest(request, "Identifiant du document manquant.");

    const doc = await env.DB.prepare(`SELECT * FROM documents WHERE id = ?`).bind(docId).first();
    if (!doc) return notFound(request, "Document introuvable.");

    // 1. Document gratuit : accessible même aux utilisateurs non authentifiés
    const isFree = String(doc.type || "").trim().toLowerCase() === "gratuit";
    if (isFree) {
      const key = await decryptDocumentKey(doc.encryptedKey, env.APP_SECRET_KEY);
      return success(request, { success: true, key, algorithm: "AES-GCM" });
    }

    // 2. Document payant : authentification Firebase + vérification de l'achat valide
    const user = await verifyFirebaseToken(request);
    const result = await env.DB.prepare(`SELECT achats FROM paniers WHERE userId = ?`).bind(user.uid).first();
    const achats = result?.achats ? JSON.parse(result.achats) : {};
    const access = achats[docId];

    if (!access || new Date(access.expiresAt) < new Date()) {
      return forbidden(request, "Accès refusé ou expiré.");
    }

    const key = await decryptDocumentKey(doc.encryptedKey, env.APP_SECRET_KEY);
    return success(request, { success: true, key, algorithm: "AES-GCM" });
  } catch (error) {
    if (error.isAuthError) return unauthorized(request, error.message);
    return serverError(request, error);
  }
}
__name(getDocumentKeyHandler, "getDocumentKeyHandler");

async function getAuthorDashboardHandler(request, env) {
  try {
    const user = await verifyFirebaseToken(request);
    const { results: authorDocs } = await env.DB.prepare(`SELECT id, title, brutPrice, price, secretAuthorPhone FROM documents WHERE userId = ?`).bind(user.uid).all();
    if (!authorDocs || authorDocs.length === 0) return success(request, { totalRevenue: 0, totalSales: 0, invoices: [], phone: null, periodStart: null });

    const authorPhone = authorDocs[0].secretAuthorPhone;
    const docIds = authorDocs.map((d) => d.id);
    const docMap = authorDocs.reduce((acc, d) => { acc[d.id] = d; return acc; }, {});

    const { results: allPaniers } = await env.DB.prepare(`SELECT achats FROM paniers`).all();
    let totalRevenue = 0, totalSales = 0;
    const invoices = [];

    const now = new Date();
    const lastResetDate = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - (now.getUTCDate() >= 15 ? 0 : 1), 15, 0, 0, 0));
    const resetTimestamp = lastResetDate.getTime();

    allPaniers.forEach((panier) => {
      if (!panier.achats) return;
      const achats = typeof panier.achats === "string" ? JSON.parse(panier.achats) : panier.achats;
      for (const [docId, data] of Object.entries(achats)) {
        if (docIds.includes(docId) && new Date(data.purchaseDate).getTime() >= resetTimestamp) {
          const doc = docMap[docId];
          const partAuteur = calculateAuthorRevenue(doc.brutPrice || doc.price);
          totalSales++;
          totalRevenue += partAuteur;
          invoices.push({
            docTitle: doc.title,
            purchaseDate: data.purchaseDate,
            revenue: partAuteur,
            paymentMethod: data.paymentMethod,
            receipt_url: data.receipt_url
          });
        }
      }
    });

    invoices.sort((a, b) => new Date(b.purchaseDate) - new Date(a.purchaseDate));
    return success(request, { totalRevenue, totalSales, invoices, phone: authorPhone, periodStart: lastResetDate.toISOString() });
  } catch (error) {
    if (error.isAuthError) return unauthorized(request, error.message);
    return serverError(request, error);
  }
}
__name(getAuthorDashboardHandler, "getAuthorDashboardHandler");

// ROUTE ADMIN 1 : Vue globale de tous les auteurs et ventes du cycle en cours
async function getAdminAuthorsDashboardHandler(request, env) {
  try {
    const user = await verifyFirebaseToken(request);
    if (!isAdminEmail(user.email)) {
      return forbidden(request, "Accès réservé aux administrateurs.");
    }

    const { results: allDocs } = await env.DB.prepare(
      `SELECT id, title, author, brutPrice, price, secretAuthorPhone, secretMobileMoneyOperator, userId FROM documents`
    ).all();
    const docMap = (allDocs || []).reduce((acc, d) => { acc[d.id] = d; return acc; }, {});

    const { results: allPaniers } = await env.DB.prepare(`SELECT achats FROM paniers`).all();

    let totalRevenue = 0;
    let totalSales = 0;
    const invoices = [];
    const authorStatsMap = new Map();

    const now = new Date();
    const lastResetDate = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - (now.getUTCDate() >= 15 ? 0 : 1), 15, 0, 0, 0));
    const resetTimestamp = lastResetDate.getTime();

    (allPaniers || []).forEach((panier) => {
      if (!panier.achats) return;
      const achats = typeof panier.achats === "string" ? JSON.parse(panier.achats) : panier.achats;

      for (const [docId, data] of Object.entries(achats)) {
        const doc = docMap[docId];
        if (!doc) continue;

        const purchaseTs = new Date(data.purchaseDate).getTime();
        if (isNaN(purchaseTs) || purchaseTs < resetTimestamp) continue;

        const partAuteur = calculateAuthorRevenue(doc.brutPrice || doc.price);

        totalSales++;
        totalRevenue += partAuteur;

        const authorPhone = doc.secretAuthorPhone || "Non renseigné";
        const authorGroupKey = doc.secretAuthorPhone || doc.userId || doc.author || "inconnu";

        if (!authorStatsMap.has(authorGroupKey)) {
          authorStatsMap.set(authorGroupKey, {
            authorName: doc.author || "Auteur",
            phone: authorPhone,
            operator: doc.secretMobileMoneyOperator || "-",
            salesCount: 0,
            totalRevenue: 0
          });
        }

        const entry = authorStatsMap.get(authorGroupKey);
        entry.salesCount += 1;
        entry.totalRevenue += partAuteur;

        invoices.push({
          docTitle: doc.title,
          authorName: doc.author || "Auteur",
          purchaseDate: data.purchaseDate,
          revenue: partAuteur,
          paymentMethod: data.paymentMethod,
          receipt_url: data.receipt_url
        });
      }
    });

    const authorsSummary = Array.from(authorStatsMap.values()).sort((a, b) => b.totalRevenue - a.totalRevenue);
    invoices.sort((a, b) => new Date(b.purchaseDate) - new Date(a.purchaseDate));

    return success(request, {
      isAdmin: true,
      totalRevenue,
      totalSales,
      authorsSummary,
      invoices,
      periodStart: lastResetDate.toISOString()
    });
  } catch (error) {
    if (error.isAuthError) return unauthorized(request, error.message);
    return serverError(request, error);
  }
}
__name(getAdminAuthorsDashboardHandler, "getAdminAuthorsDashboardHandler");

// ROUTE ADMIN 2 : Consultation et filtrage des reversements quotidiens & mensuels
async function getAdminPayoutsHandler(request, env) {
  try {
    const user = await verifyFirebaseToken(request);
    if (!isAdminEmail(user.email)) {
      return forbidden(request, "Accès réservé aux administrateurs.");
    }

    await ensurePayoutsSchema(env);

    const url = new URL(request.url);
    const typeFilter = (url.searchParams.get("type") || "").trim();
    const periodFilter = (url.searchParams.get("period") || "").trim();

    let query = `SELECT period_type, period_key, author_name, author_phone, operator, sales_count, total_amount, updated_at
                 FROM payouts WHERE 1=1`;
    const bindings = [];

    if (typeFilter === "daily" || typeFilter === "monthly") {
      query += ` AND period_type = ?`;
      bindings.push(typeFilter);
    }

    if (periodFilter) {
      query += ` AND period_key LIKE ?`;
      bindings.push(`%${periodFilter}%`);
    }

    query += ` ORDER BY period_key DESC, total_amount DESC`;

    const { results } = await env.DB.prepare(query).bind(...bindings).all();
    return success(request, { payouts: results || [] });
  } catch (error) {
    if (error.isAuthError) return unauthorized(request, error.message);
    return serverError(request, error);
  }
}
__name(getAdminPayoutsHandler, "getAdminPayoutsHandler");

export default {
  async fetch(request, env, ctx) {
    try {
      const url = new URL(request.url);
      const path = url.pathname.replace(/^\/w5(?=\/|$)/, "") || "/";

      if (request.method === "OPTIONS") return handleOptions(request);
      if (request.method === "POST" && path === "/s2s/pdf") return await s2sPdfWebhookHandler(request, env);
      if (request.method === "GET" && path === "/documents") return getDocumentsHandler(request, env);
      if (request.method === "POST" && path === "/api/upload") return uploadHandler(request, env);
      if (request.method === "GET" && path.startsWith("/api/download/")) return downloadHandler(request, env, path.replace("/api/download/", ""));
      if (request.method === "GET" && path.startsWith("/api/preview/")) return previewHandler(request, env, path.replace("/api/preview/", ""));
      if (request.method === "GET" && path === "/panier") return getPanierHandler(request, env);
      if (request.method === "POST" && path === "/api/pay-and-distribute") return await initiatePdfPaymentHandler(request, env);
      if (request.method === "GET" && path.startsWith("/api/get-key/")) return getDocumentKeyHandler(request, env, path.replace("/api/get-key/", ""));
      if (request.method === "GET" && path === "/api/author-dashboard") return await getAuthorDashboardHandler(request, env);
      if (request.method === "GET" && path === "/api/admin/authors-dashboard") return await getAdminAuthorsDashboardHandler(request, env);
      if (request.method === "GET" && path === "/api/admin/payouts") return await getAdminPayoutsHandler(request, env);
      return notFound(request, "Route introuvable.");
    } catch (error) {
      return serverError(request, error);
    }
  }
};
