/// <reference types="@cloudflare/workers-types" />

export interface Env {
  DB: D1Database;
  ASSETS: Fetcher;
  ENCRYPTION_SECRET: string;
  BREVO_API_KEY?: string;
  SENDER_EMAIL?: string;
}

interface UserRecord {
  id: string;
  email: string;
  password_hash: string | null;
  password_salt: string | null;
  encrypted_groq_key: string | null;
  groq_iv: string | null;
  created_at: number;
}

interface ScheduleItemRow {
  id: string;
  user_id: string;
  schedule_date: string;
  start_time: string;
  duration_mins: number;
  title: string;
  category: string;
  notes: string | null;
  completed: number;
  sort_order: number;
}

interface OtpRow {
  email: string;
  code_hash: string;
  expires_at: number;
  attempts: number;
}

interface GroqTaskInput {
  start_time?: string;
  duration_mins?: number;
  title?: string;
  category?: string;
  notes?: string;
}

interface GroqScheduleResponse {
  assistant_reply?: string;
  action?: "replace" | "append" | "chat_only";
  tasks?: GroqTaskInput[];
}

interface ChatHistoryTurn {
  role: "user" | "assistant";
  content: string;
}

const SESSION_COOKIE_NAME = "chronogroq_session";
const SESSION_MAX_AGE_SECS = 2592000; // 30 days
const OTP_EXPIRY_MS = 10 * 60 * 1000; // 10 minutes
const OTP_MAX_ATTEMPTS = 5;

const ALLOWED_MODELS = new Set([
  "openai/gpt-oss-120b",
  "openai/gpt-oss-20b",
]);

const ALLOWED_CATEGORIES = new Set([
  "Study",
  "Revision",
  "Practice",
  "Break",
  "Exam Prep",
  "Project",
  "Group Discussion",
  "Model Making",
  "Gaming",
]);

const CAPACITOR_ORIGINS = new Set([
  "https://localhost",
  "http://localhost",
  "capacitor://localhost",
]);

/* ==================== Utility & Crypto Helpers ==================== */

function jsonResponse(
  data: unknown,
  status = 200,
  extraHeaders: Record<string, string> = {}
): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...extraHeaders,
    },
  });
}

async function readJsonBody<T>(request: Request): Promise<T | null> {
  try {
    return (await request.json()) as T;
  } catch {
    return null;
  }
}

function getCorsHeaders(request: Request): Record<string, string> {
  const origin = request.headers.get("Origin") ?? "";
  if (CAPACITOR_ORIGINS.has(origin) || origin.startsWith("http://localhost:")) {
    return {
      "Access-Control-Allow-Origin": origin,
      "Access-Control-Allow-Methods": "GET, POST, PATCH, DELETE, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization",
      "Access-Control-Allow-Credentials": "true",
    };
  }
  return {};
}

function withCors(response: Response, request: Request): Response {
  const cors = getCorsHeaders(request);
  if (Object.keys(cors).length === 0) return response;
  const headers = new Headers(response.headers);
  for (const [k, v] of Object.entries(cors)) headers.set(k, v);
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

function hexToBytes(hex: string): Uint8Array<ArrayBuffer> {
  const len = Math.floor(hex.length / 2);
  const bytes = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const chunk = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...chunk);
  }
  return btoa(binary);
}

function base64ToBytes(b64: string): Uint8Array<ArrayBuffer> {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

async function sha256Hex(input: string): Promise<string> {
  const encoded = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest("SHA-256", encoded);
  return bytesToHex(new Uint8Array(digest));
}

function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

async function hashPassword(
  password: string,
  saltHex?: string
): Promise<{ hash: string; salt: string }> {
  const saltBytes: Uint8Array<ArrayBuffer> = saltHex
    ? hexToBytes(saltHex)
    : crypto.getRandomValues(new Uint8Array(16));

  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const derived = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt: saltBytes,
      iterations: 100_000,
      hash: "SHA-256",
    },
    keyMaterial,
    256
  );

  return {
    hash: bytesToHex(new Uint8Array(derived)),
    salt: saltHex ?? bytesToHex(saltBytes),
  };
}

async function verifyPassword(
  password: string,
  storedHash: string,
  storedSalt: string
): Promise<boolean> {
  const { hash } = await hashPassword(password, storedSalt);
  return constantTimeEqual(hash, storedHash);
}

function generateSixDigitOtp(): string {
  // Rejection sampling eliminates modulo bias over [0, 999999]
  const limit = Math.floor(0x100000000 / 1_000_000) * 1_000_000;
  const buf = new Uint32Array(1);
  while (true) {
    crypto.getRandomValues(buf);
    if (buf[0] < limit) {
      return (buf[0] % 1_000_000).toString().padStart(6, "0");
    }
  }
}

function generateSessionToken(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return bytesToHex(bytes);
}

async function deriveAesGcmKey(secret: string): Promise<CryptoKey> {
  if (!secret || secret.length < 16) {
    throw new Error("ENCRYPTION_SECRET must be set and at least 16 characters.");
  }
  const keyMaterial = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(secret)
  );
  return crypto.subtle.importKey(
    "raw",
    keyMaterial,
    { name: "AES-GCM" },
    false,
    ["encrypt", "decrypt"]
  );
}

async function encryptApiKey(
  plaintext: string,
  secret: string
): Promise<{ encrypted: string; iv: string }> {
  const key = await deriveAesGcmKey(secret);
  const ivBytes = new Uint8Array(12);
  crypto.getRandomValues(ivBytes);
  const cipherBuffer = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: ivBytes },
    key,
    new TextEncoder().encode(plaintext)
  );
  return {
    encrypted: bytesToBase64(new Uint8Array(cipherBuffer)),
    iv: bytesToBase64(ivBytes),
  };
}

async function decryptApiKey(
  encryptedB64: string,
  ivB64: string,
  secret: string
): Promise<string> {
  const key = await deriveAesGcmKey(secret);
  const plainBuffer = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: base64ToBytes(ivB64) },
    key,
    base64ToBytes(encryptedB64)
  );
  return new TextDecoder().decode(plainBuffer);
}

function parseCookies(cookieHeader: string | null): Record<string, string> {
  const map: Record<string, string> = {};
  if (!cookieHeader) return map;
  for (const part of cookieHeader.split(";")) {
    const eqIdx = part.indexOf("=");
    if (eqIdx === -1) continue;
    const key = part.slice(0, eqIdx).trim();
    const val = part.slice(eqIdx + 1).trim();
    if (key) map[key] = decodeURIComponent(val);
  }
  return map;
}

function buildSessionCookie(token: string, maxAge: number): string {
  return `${SESSION_COOKIE_NAME}=${encodeURIComponent(token)}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${maxAge}`;
}

function extractSessionToken(request: Request): string | null {
  const authHeader = request.headers.get("Authorization");
  if (authHeader?.startsWith("Bearer ")) {
    const bearer = authHeader.slice(7).trim();
    if (bearer.length >= 32) return bearer;
  }
  const cookies = parseCookies(request.headers.get("Cookie"));
  const cookieToken = cookies[SESSION_COOKIE_NAME];
  return cookieToken && cookieToken.length >= 32 ? cookieToken : null;
}

function isValidEmail(email: string): boolean {
  return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email) && email.length <= 254;
}

function isValidDateString(dateStr: string): boolean {
  return /^\d{4}-\d{2}-\d{2}$/.test(dateStr);
}

function normalizeTimeString(raw: unknown): string {
  if (typeof raw !== "string") return "09:00";
  const match = raw.trim().match(/^(\d{1,2}):(\d{2})$/);
  if (!match) return "09:00";
  const hour = Math.min(23, Math.max(0, parseInt(match[1], 10)));
  const min = Math.min(59, Math.max(0, parseInt(match[2], 10)));
  return `${hour.toString().padStart(2, "0")}:${min.toString().padStart(2, "0")}`;
}

function normalizeCategory(raw: unknown): string {
  if (typeof raw === "string") {
    const trimmed = raw.trim();
    if (ALLOWED_CATEGORIES.has(trimmed)) return trimmed;
    const lower = trimmed.toLowerCase();
    if (lower.includes("rev")) return "Revision";
    if (lower.includes("prac") || lower.includes("prob") || lower.includes("quiz")) {
      return "Practice";
    }
    if (lower.includes("break") || lower.includes("rest") || lower.includes("meal")) {
      return "Break";
    }
    if (lower.includes("exam") || lower.includes("test") || lower.includes("mock")) {
      return "Exam Prep";
    }
    if (lower.includes("project") || lower.includes("build") || lower.includes("code")) {
      return "Project";
    }
    if (lower.includes("group") || lower.includes("discuss") || lower.includes("team")) {
      return "Group Discussion";
    }
    if (lower.includes("model") || lower.includes("3d") || lower.includes("cad")) {
      return "Model Making";
    }
    if (lower.includes("gam") || lower.includes("play")) {
      return "Gaming";
    }
  }
  return "Study";
}

function clampDuration(raw: unknown): number {
  const parsed = typeof raw === "number" ? raw : Number(raw);
  if (!Number.isFinite(parsed)) return 45;
  return Math.min(480, Math.max(5, Math.round(parsed)));
}

async function getAuthenticatedUser(
  request: Request,
  env: Env
): Promise<UserRecord | null> {
  const token = extractSessionToken(request);
  if (!token) return null;

  const tokenHash = await sha256Hex(token);
  const now = Date.now();
  const row = await env.DB.prepare(
    `SELECT u.id, u.email, u.password_hash, u.password_salt,
            u.encrypted_groq_key, u.groq_iv, u.created_at
     FROM sessions s
     INNER JOIN users u ON u.id = s.user_id
     WHERE s.token_hash = ? AND s.expires_at > ?`
  )
    .bind(tokenHash, now)
    .first<UserRecord>();

  return row ?? null;
}

async function fetchScheduleForDate(
  env: Env,
  userId: string,
  scheduleDate: string
): Promise<ScheduleItemRow[]> {
  const { results } = await env.DB.prepare(
    `SELECT id, user_id, schedule_date, start_time, duration_mins, title, category, notes, completed, sort_order
     FROM schedule_items
     WHERE user_id = ? AND schedule_date = ?
     ORDER BY start_time ASC, sort_order ASC`
  )
    .bind(userId, scheduleDate)
    .all<ScheduleItemRow>();

  return results ?? [];
}

/* ==================== Auth Endpoints ==================== */

async function handleCheckEmail(request: Request, env: Env): Promise<Response> {
  const body = await readJsonBody<{ email?: string }>(request);
  const email = body?.email?.trim().toLowerCase() ?? "";

  if (!isValidEmail(email)) {
    return jsonResponse({ error: "Please enter a valid email address." }, 400);
  }

  const row = await env.DB.prepare(
    `SELECT id, password_hash FROM users WHERE email = ?`
  )
    .bind(email)
    .first<{ id: string; password_hash: string | null }>();

  return jsonResponse({
    exists: Boolean(row),
    hasPassword: Boolean(row?.password_hash),
  });
}

async function handlePasswordLogin(request: Request, env: Env): Promise<Response> {
  const body = await readJsonBody<{ email?: string; password?: string }>(request);
  const email = body?.email?.trim().toLowerCase() ?? "";
  const password = body?.password ?? "";

  if (!isValidEmail(email) || password.length < 1) {
    return jsonResponse({ error: "Enter your email and password." }, 400);
  }

  const user = await env.DB.prepare(
    `SELECT id, email, password_hash, password_salt, encrypted_groq_key, groq_iv, created_at
     FROM users WHERE email = ?`
  )
    .bind(email)
    .first<UserRecord>();

  if (!user || !user.password_hash || !user.password_salt) {
    return jsonResponse({ error: "Invalid email or password." }, 401);
  }

  const valid = await verifyPassword(password, user.password_hash, user.password_salt);
  if (!valid) {
    return jsonResponse({ error: "Invalid email or password." }, 401);
  }

  const rawToken = generateSessionToken();
  const tokenHash = await sha256Hex(rawToken);
  const sessionExpiresAt = Date.now() + SESSION_MAX_AGE_SECS * 1000;

  await env.DB.prepare(
    `INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)`
  )
    .bind(tokenHash, user.id, sessionExpiresAt)
    .run();

  return jsonResponse(
    {
      authenticated: true,
      email: user.email,
      hasGroqKey: Boolean(user.encrypted_groq_key && user.groq_iv),
      sessionToken: rawToken,
    },
    200,
    { "Set-Cookie": buildSessionCookie(rawToken, SESSION_MAX_AGE_SECS) }
  );
}

async function handleRequestOtp(request: Request, env: Env): Promise<Response> {
  const body = await readJsonBody<{ email?: string }>(request);
  const email = body?.email?.trim().toLowerCase() ?? "";

  if (!isValidEmail(email)) {
    return jsonResponse({ error: "Please enter a valid email address." }, 400);
  }

  const code = generateSixDigitOtp();
  const codeHash = await sha256Hex(code);
  const expiresAt = Date.now() + OTP_EXPIRY_MS;

  await env.DB.prepare(
    `INSERT INTO otp_codes (email, code_hash, expires_at, attempts)
     VALUES (?, ?, ?, 0)
     ON CONFLICT(email) DO UPDATE SET
       code_hash = excluded.code_hash,
       expires_at = excluded.expires_at,
       attempts = 0`
  )
    .bind(email, codeHash, expiresAt)
    .run();

  if (!env.BREVO_API_KEY || !env.SENDER_EMAIL) {
    console.log(`[AyuraSync DEV OTP] Email: ${email} | Code: ${code}`);
    return jsonResponse({ ok: true, devMode: true });
  }

  const emailHtml = `
    <div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; max-width: 480px; margin: 0 auto; padding: 24px; color: #0f172a;">
      <h2 style="margin: 0 0 12px; color: #4f46e5;">AyuraSync Verification Code</h2>
      <p style="margin: 0 0 18px; font-size: 15px; line-height: 1.5;">
        Enter this 6-digit code to verify your email and set your AyuraSync password. It expires in 10 minutes.
      </p>
      <div style="font-size: 32px; font-weight: 700; letter-spacing: 8px; text-align: center; padding: 16px; background: #f1f5f9; border-radius: 10px; color: #0f172a;">
        ${code}
      </div>
      <p style="margin: 18px 0 0; font-size: 12px; color: #64748b;">
        If you did not request this code, you can safely ignore this email.
      </p>
    </div>
  `;

  const brevoRes = await fetch("https://api.brevo.com/v3/smtp/email", {
    method: "POST",
    headers: {
      "api-key": env.BREVO_API_KEY,
      accept: "application/json",
      "content-type": "application/json",
    },
    body: JSON.stringify({
      sender: { name: "AyuraSync", email: env.SENDER_EMAIL },
      to: [{ email }],
      subject: `Your AyuraSync verification code: ${code}`,
      htmlContent: emailHtml,
      textContent: `Your AyuraSync verification code is ${code}. It expires in 10 minutes.`,
    }),
  });

  if (!brevoRes.ok) {
    const errText = await brevoRes.text();
    console.error("Brevo API error:", brevoRes.status, errText);
    return jsonResponse(
      { error: "Unable to send verification email. Please check email configuration." },
      502
    );
  }

  return jsonResponse({ ok: true, devMode: false });
}

async function handleVerifyOtpSetPassword(
  request: Request,
  env: Env
): Promise<Response> {
  const body = await readJsonBody<{
    email?: string;
    code?: string;
    newPassword?: string;
  }>(request);

  const email = body?.email?.trim().toLowerCase() ?? "";
  const code = body?.code?.trim() ?? "";
  const newPassword = body?.newPassword ?? "";

  if (!isValidEmail(email) || !/^\d{6}$/.test(code)) {
    return jsonResponse({ error: "Enter a valid email and 6-digit OTP code." }, 400);
  }
  if (newPassword.length < 8 || newPassword.length > 128) {
    return jsonResponse(
      { error: "Password must be between 8 and 128 characters." },
      400
    );
  }

  const otpRow = await env.DB.prepare(
    `SELECT email, code_hash, expires_at, attempts FROM otp_codes WHERE email = ?`
  )
    .bind(email)
    .first<OtpRow>();

  if (!otpRow) {
    return jsonResponse({ error: "No active code found. Request a new OTP." }, 401);
  }

  if (Date.now() > otpRow.expires_at) {
    await env.DB.prepare(`DELETE FROM otp_codes WHERE email = ?`).bind(email).run();
    return jsonResponse({ error: "Code expired. Please request a new one." }, 401);
  }

  if (otpRow.attempts >= OTP_MAX_ATTEMPTS) {
    await env.DB.prepare(`DELETE FROM otp_codes WHERE email = ?`).bind(email).run();
    return jsonResponse(
      { error: "Too many failed attempts. Please request a new code." },
      429
    );
  }

  const submittedHash = await sha256Hex(code);
  if (!constantTimeEqual(submittedHash, otpRow.code_hash)) {
    const nextAttempts = otpRow.attempts + 1;
    await env.DB.prepare(`UPDATE otp_codes SET attempts = ? WHERE email = ?`)
      .bind(nextAttempts, email)
      .run();
    const remaining = Math.max(0, OTP_MAX_ATTEMPTS - nextAttempts);
    return jsonResponse(
      { error: `Invalid code. ${remaining} attempt${remaining === 1 ? "" : "s"} remaining.` },
      401
    );
  }

  // Delete used OTP immediately
  await env.DB.prepare(`DELETE FROM otp_codes WHERE email = ?`).bind(email).run();

  const { hash, salt } = await hashPassword(newPassword);

  let user = await env.DB.prepare(
    `SELECT id, email, password_hash, password_salt, encrypted_groq_key, groq_iv, created_at
     FROM users WHERE email = ?`
  )
    .bind(email)
    .first<UserRecord>();

  if (!user) {
    const userId = crypto.randomUUID();
    const createdAt = Date.now();
    await env.DB.prepare(
      `INSERT INTO users (id, email, password_hash, password_salt, created_at)
       VALUES (?, ?, ?, ?, ?)`
    )
      .bind(userId, email, hash, salt, createdAt)
      .run();
    user = {
      id: userId,
      email,
      password_hash: hash,
      password_salt: salt,
      encrypted_groq_key: null,
      groq_iv: null,
      created_at: createdAt,
    };
  } else {
    // Password reset / change: update hash and revoke older sessions
    await env.DB.batch([
      env.DB.prepare(
        `UPDATE users SET password_hash = ?, password_salt = ? WHERE id = ?`
      ).bind(hash, salt, user.id),
      env.DB.prepare(`DELETE FROM sessions WHERE user_id = ?`).bind(user.id),
    ]);
  }

  // Issue fresh 30-day session
  const rawToken = generateSessionToken();
  const tokenHash = await sha256Hex(rawToken);
  const sessionExpiresAt = Date.now() + SESSION_MAX_AGE_SECS * 1000;

  await env.DB.prepare(
    `INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)`
  )
    .bind(tokenHash, user.id, sessionExpiresAt)
    .run();

  return jsonResponse(
    {
      authenticated: true,
      email: user.email,
      hasGroqKey: Boolean(user.encrypted_groq_key && user.groq_iv),
      sessionToken: rawToken,
    },
    200,
    { "Set-Cookie": buildSessionCookie(rawToken, SESSION_MAX_AGE_SECS) }
  );
}

async function handleGetMe(request: Request, env: Env): Promise<Response> {
  const user = await getAuthenticatedUser(request, env);
  if (!user) {
    return jsonResponse({ authenticated: false }, 200);
  }
  return jsonResponse({
    authenticated: true,
    email: user.email,
    hasGroqKey: Boolean(user.encrypted_groq_key && user.groq_iv),
  });
}

async function handleSaveGroqKey(
  request: Request,
  env: Env,
  user: UserRecord
): Promise<Response> {
  const body = await readJsonBody<{ groqApiKey?: string }>(request);
  const groqApiKey = body?.groqApiKey?.trim() ?? "";

  if (!groqApiKey || groqApiKey.length < 20) {
    return jsonResponse(
      { error: "Please provide a valid Groq API key (starts with gsk_)." },
      400
    );
  }

  if (!env.ENCRYPTION_SECRET) {
    return jsonResponse(
      { error: "Server ENCRYPTION_SECRET is not configured." },
      500
    );
  }

  const { encrypted, iv } = await encryptApiKey(groqApiKey, env.ENCRYPTION_SECRET);
  await env.DB.prepare(
    `UPDATE users SET encrypted_groq_key = ?, groq_iv = ? WHERE id = ?`
  )
    .bind(encrypted, iv, user.id)
    .run();

  return jsonResponse({ ok: true, hasGroqKey: true });
}

async function handleLogout(request: Request, env: Env): Promise<Response> {
  const token = extractSessionToken(request);
  if (token) {
    const tokenHash = await sha256Hex(token);
    await env.DB.prepare(`DELETE FROM sessions WHERE token_hash = ?`)
      .bind(tokenHash)
      .run();
  }
  return jsonResponse(
    { ok: true },
    200,
    { "Set-Cookie": buildSessionCookie("", 0) }
  );
}

/* ==================== Groq AI Schedule Generator ==================== */

async function handleChat(
  request: Request,
  env: Env,
  user: UserRecord
): Promise<Response> {
  if (!user.encrypted_groq_key || !user.groq_iv) {
    return jsonResponse(
      {
        error: "GROQ_KEY_MISSING",
        message: "Please add your Groq API key in Settings before using the AI planner.",
      },
      400
    );
  }

  if (!env.ENCRYPTION_SECRET) {
    return jsonResponse(
      { error: "Server ENCRYPTION_SECRET is not configured." },
      500
    );
  }

  const body = await readJsonBody<{
    message?: string;
    scheduleDate?: string;
    currentTasks?: ScheduleItemRow[];
    chatHistory?: ChatHistoryTurn[];
    model?: string;
  }>(request);

  const message = body?.message?.trim() ?? "";
  const scheduleDate = body?.scheduleDate?.trim() ?? "";
  const requestedModel = body?.model?.trim() ?? "openai/gpt-oss-120b";
  const model = ALLOWED_MODELS.has(requestedModel)
    ? requestedModel
    : "openai/gpt-oss-120b";

  if (!message) {
    return jsonResponse({ error: "Message cannot be empty." }, 400);
  }
  if (!isValidDateString(scheduleDate)) {
    return jsonResponse({ error: "Invalid scheduleDate. Expected YYYY-MM-DD." }, 400);
  }

  let groqApiKey: string;
  try {
    groqApiKey = await decryptApiKey(
      user.encrypted_groq_key,
      user.groq_iv,
      env.ENCRYPTION_SECRET
    );
  } catch {
    return jsonResponse(
      {
        error: "GROQ_KEY_MISSING",
        message: "Stored Groq API key could not be decrypted. Please re-enter it.",
      },
      400
    );
  }

  // Always ground the LLM on the authoritative tasks from D1 for this date
  const dbTasks = await fetchScheduleForDate(env, user.id, scheduleDate);
  const contextTasks =
    dbTasks.length > 0
      ? dbTasks.map((t) => ({
          start_time: t.start_time,
          duration_mins: t.duration_mins,
          title: t.title,
          category: t.category,
          notes: t.notes ?? "",
          completed: Boolean(t.completed),
        }))
      : [];

  const systemPrompt = `You are AyuraSync, an expert student academic coach and time-management planner.
Target Schedule Date: ${scheduleDate}

Current tasks already saved for ${scheduleDate}:
${JSON.stringify(contextTasks)}

PLANNING RULES:
1. Analyze the student's goal, available hours, exam deadlines, energy levels, and existing tasks.
2. Build realistic, non-overlapping time blocks using Pomodoro/spaced study blocks (40-55 min study blocks), active recall / problem-solving practice, and explicit 10-15 minute breaks between heavy blocks.
3. Choose the right "action":
  - "replace": When creating a fresh schedule, reorganizing the day, or shifting existing tasks. Return the complete updated list of tasks for the day.
  - "append": When adding new study blocks onto the existing schedule without modifying existing blocks. Return ONLY the newly added tasks.
  - "chat_only": When answering a study question, offering encouragement, or asking for clarification without changing the schedule. Return an empty "tasks" array.
4. Use strict 24-hour "HH:MM" format for start_time (e.g., "09:00", "16:30").
5. Allowed categories: "Study", "Revision", "Practice", "Break", "Exam Prep", "Project", "Group Discussion", "Model Making", "Gaming".

You MUST respond with valid JSON matching this exact schema and no extra keys:
{
  "assistant_reply": "Encouraging, concise explanation of the schedule strategy",
  "action": "replace" | "append" | "chat_only",
  "tasks": [
    {
      "start_time": "16:00",
      "duration_mins": 50,
      "title": "Physics Chapter 3: Laws of Motion Notes",
      "category": "Study",
      "notes": "Focus on free-body diagrams and active recall summary"
    }
  ]
}`;

  const sanitizedHistory: Array<{ role: "user" | "assistant"; content: string }> = [];
  if (Array.isArray(body?.chatHistory)) {
    for (const turn of body.chatHistory.slice(-10)) {
      if (
        (turn.role === "user" || turn.role === "assistant") &&
        typeof turn.content === "string" &&
        turn.content.trim().length > 0
      ) {
        sanitizedHistory.push({
          role: turn.role,
          content: turn.content.slice(0, 1500),
        });
      }
    }
  }

  const groqPayload = {
    model,
    temperature: 0.4,
    reasoning_effort: "medium",
    response_format: { type: "json_object" },
    messages: [
      { role: "system", content: systemPrompt },
      ...sanitizedHistory,
      { role: "user", content: message },
    ],
  };

  const groqRes = await fetch("https://api.groq.com/openai/v1/chat/completions", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${groqApiKey}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify(groqPayload),
  });

  if (!groqRes.ok) {
    const errBody = await groqRes.text();
    if (groqRes.status === 401) {
      return jsonResponse(
        { error: "Invalid Groq API key. Please update your key in Settings." },
        401
      );
    }
    if (groqRes.status === 429) {
      return jsonResponse(
        { error: "Groq rate limit reached. Wait a moment or switch to GPT-OSS 20B." },
        429
      );
    }
    console.error("Groq error:", groqRes.status, errBody);
    return jsonResponse(
      { error: `Groq API error (${groqRes.status}). Please try again.` },
      502
    );
  }

  const groqJson = (await groqRes.json()) as {
    choices?: Array<{ message?: { content?: string } }>;
  };
  const rawContent = groqJson.choices?.[0]?.message?.content?.trim() ?? "";

  let parsed: GroqScheduleResponse;
  try {
    const cleaned = rawContent
      .replace(/^```json\s*/i, "")
      .replace(/^```\s*/i, "")
      .replace(/\s*```$/, "");
    parsed = JSON.parse(cleaned) as GroqScheduleResponse;
  } catch {
    return jsonResponse(
      { error: "AI returned malformed JSON. Please rephrase and try again." },
      502
    );
  }

  const assistantReply =
    typeof parsed.assistant_reply === "string" && parsed.assistant_reply.trim()
      ? parsed.assistant_reply.trim()
      : "I've updated your study plan.";

  const action =
    parsed.action === "replace" ||
    parsed.action === "append" ||
    parsed.action === "chat_only"
      ? parsed.action
      : "chat_only";

  const incomingTasks = Array.isArray(parsed.tasks) ? parsed.tasks : [];

  if (action === "replace" || (action === "append" && incomingTasks.length > 0)) {
    const statements: D1PreparedStatement[] = [];
    let baseOrder = 0;

    if (action === "replace") {
      statements.push(
        env.DB.prepare(
          `DELETE FROM schedule_items WHERE user_id = ? AND schedule_date = ?`
        ).bind(user.id, scheduleDate)
      );
    } else {
      const maxRow = await env.DB.prepare(
        `SELECT COALESCE(MAX(sort_order), -1) AS max_order
         FROM schedule_items
         WHERE user_id = ? AND schedule_date = ?`
      )
        .bind(user.id, scheduleDate)
        .first<{ max_order: number }>();
      baseOrder = (maxRow?.max_order ?? -1) + 1;
    }

    const insertStmt = env.DB.prepare(
      `INSERT INTO schedule_items
       (id, user_id, schedule_date, start_time, duration_mins, title, category, notes, completed, sort_order)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?)`
    );

    incomingTasks.slice(0, 40).forEach((task, idx) => {
      const title =
        typeof task.title === "string" && task.title.trim()
          ? task.title.trim().slice(0, 160)
          : "Focused Study Block";
      const startTime = normalizeTimeString(task.start_time);
      const durationMins = clampDuration(task.duration_mins);
      const category = normalizeCategory(task.category);
      const notes =
        typeof task.notes === "string" ? task.notes.trim().slice(0, 500) : "";

      statements.push(
        insertStmt.bind(
          crypto.randomUUID(),
          user.id,
          scheduleDate,
          startTime,
          durationMins,
          title,
          category,
          notes,
          baseOrder + idx
        )
      );
    });

    if (statements.length > 0) {
      await env.DB.batch(statements);
    }
  }

  const savedTasks = await fetchScheduleForDate(env, user.id, scheduleDate);

  return jsonResponse({
    assistant_reply: assistantReply,
    action,
    tasks: savedTasks,
  });
}

/* ==================== Schedule CRUD Endpoints ==================== */

async function handleGetSchedule(
  request: Request,
  env: Env,
  user: UserRecord
): Promise<Response> {
  const url = new URL(request.url);
  const date = url.searchParams.get("date") ?? "";
  if (!isValidDateString(date)) {
    return jsonResponse({ error: "Query parameter 'date' (YYYY-MM-DD) is required." }, 400);
  }
  const tasks = await fetchScheduleForDate(env, user.id, date);
  return jsonResponse({ date, tasks });
}

async function handleCreateTask(
  request: Request,
  env: Env,
  user: UserRecord
): Promise<Response> {
  const body = await readJsonBody<{
    schedule_date?: string;
    start_time?: string;
    duration_mins?: number;
    title?: string;
    category?: string;
    notes?: string;
  }>(request);

  const scheduleDate = body?.schedule_date?.trim() ?? "";
  const title = body?.title?.trim() ?? "";

  if (!isValidDateString(scheduleDate)) {
    return jsonResponse({ error: "Invalid schedule_date (YYYY-MM-DD)." }, 400);
  }
  if (!title) {
    return jsonResponse({ error: "Task title is required." }, 400);
  }

  const startTime = normalizeTimeString(body?.start_time);
  const durationMins = clampDuration(body?.duration_mins);
  const category = normalizeCategory(body?.category);
  const notes = typeof body?.notes === "string" ? body.notes.trim().slice(0, 500) : "";

  const maxRow = await env.DB.prepare(
    `SELECT COALESCE(MAX(sort_order), -1) AS max_order
     FROM schedule_items
     WHERE user_id = ? AND schedule_date = ?`
  )
    .bind(user.id, scheduleDate)
    .first<{ max_order: number }>();

  const id = crypto.randomUUID();
  const sortOrder = (maxRow?.max_order ?? -1) + 1;

  await env.DB.prepare(
    `INSERT INTO schedule_items
     (id, user_id, schedule_date, start_time, duration_mins, title, category, notes, completed, sort_order)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?)`
  )
    .bind(
      id,
      user.id,
      scheduleDate,
      startTime,
      durationMins,
      title.slice(0, 160),
      category,
      notes,
      sortOrder
    )
    .run();

  const created: ScheduleItemRow = {
    id,
    user_id: user.id,
    schedule_date: scheduleDate,
    start_time: startTime,
    duration_mins: durationMins,
    title: title.slice(0, 160),
    category,
    notes,
    completed: 0,
    sort_order: sortOrder,
  };

  return jsonResponse({ task: created }, 201);
}

async function handleUpdateTask(
  request: Request,
  env: Env,
  user: UserRecord,
  taskId: string
): Promise<Response> {
  const existing = await env.DB.prepare(
    `SELECT id, user_id, schedule_date, start_time, duration_mins, title, category, notes, completed, sort_order
     FROM schedule_items
     WHERE id = ? AND user_id = ?`
  )
    .bind(taskId, user.id)
    .first<ScheduleItemRow>();

  if (!existing) {
    return jsonResponse({ error: "Task not found." }, 404);
  }

  const body = await readJsonBody<{
    completed?: number | boolean;
    title?: string;
    start_time?: string;
    duration_mins?: number;
    category?: string;
    notes?: string;
  }>(request);

  if (!body) {
    return jsonResponse({ error: "Invalid JSON payload." }, 400);
  }

  const completed =
    body.completed !== undefined ? (body.completed ? 1 : 0) : existing.completed;
  const title =
    typeof body.title === "string" && body.title.trim()
      ? body.title.trim().slice(0, 160)
      : existing.title;
  const startTime =
    body.start_time !== undefined
      ? normalizeTimeString(body.start_time)
      : existing.start_time;
  const durationMins =
    body.duration_mins !== undefined
      ? clampDuration(body.duration_mins)
      : existing.duration_mins;
  const category =
    body.category !== undefined
      ? normalizeCategory(body.category)
      : existing.category;
  const notes =
    body.notes !== undefined
      ? String(body.notes).trim().slice(0, 500)
      : existing.notes ?? "";

  await env.DB.prepare(
    `UPDATE schedule_items
     SET completed = ?, title = ?, start_time = ?, duration_mins = ?, category = ?, notes = ?
     WHERE id = ? AND user_id = ?`
  )
    .bind(completed, title, startTime, durationMins, category, notes, taskId, user.id)
    .run();

  return jsonResponse({
    task: {
      ...existing,
      completed,
      title,
      start_time: startTime,
      duration_mins: durationMins,
      category,
      notes,
    },
  });
}

async function handleDeleteTask(
  env: Env,
  user: UserRecord,
  taskId: string
): Promise<Response> {
  const result = await env.DB.prepare(
    `DELETE FROM schedule_items WHERE id = ? AND user_id = ?`
  )
    .bind(taskId, user.id)
    .run();

  if ((result.meta?.changes ?? 0) === 0) {
    return jsonResponse({ error: "Task not found." }, 404);
  }

  return jsonResponse({ ok: true, id: taskId });
}

/* ==================== Main Worker Fetch Router ==================== */

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const { pathname } = url;
    const method = request.method.toUpperCase();

    // Serve static frontend assets for all non-API paths
    if (!pathname.startsWith("/api/")) {
      return env.ASSETS.fetch(request);
    }

    if (method === "OPTIONS") {
      return new Response(null, { status: 204, headers: getCorsHeaders(request) });
    }

    const reply = async (): Promise<Response> => {
      // Public auth routes
      if (pathname === "/api/auth/check-email" && method === "POST") {
        return await handleCheckEmail(request, env);
      }
      if (pathname === "/api/auth/login" && method === "POST") {
        return await handlePasswordLogin(request, env);
      }
      if (pathname === "/api/auth/request-otp" && method === "POST") {
        return await handleRequestOtp(request, env);
      }
      if (pathname === "/api/auth/verify-otp-password" && method === "POST") {
        return await handleVerifyOtpSetPassword(request, env);
      }
      if (pathname === "/api/auth/logout" && method === "POST") {
        return await handleLogout(request, env);
      }
      if (pathname === "/api/me" && method === "GET") {
        return await handleGetMe(request, env);
      }

      // Protected routes require a valid session
      const user = await getAuthenticatedUser(request, env);
      if (!user) {
        return jsonResponse({ error: "Unauthorized. Please log in." }, 401);
      }

      if (pathname === "/api/settings/groq-key" && method === "POST") {
        return await handleSaveGroqKey(request, env, user);
      }

      if (pathname === "/api/chat" && method === "POST") {
        return await handleChat(request, env, user);
      }

      if (pathname === "/api/schedule" && method === "GET") {
        return await handleGetSchedule(request, env, user);
      }

      if (pathname === "/api/schedule" && method === "POST") {
        return await handleCreateTask(request, env, user);
      }

      const scheduleIdMatch = pathname.match(/^\/api\/schedule\/([a-zA-Z0-9-]+)$/);
      if (scheduleIdMatch) {
        const taskId = scheduleIdMatch[1];
        if (method === "PATCH") {
          return await handleUpdateTask(request, env, user, taskId);
        }
        if (method === "DELETE") {
          return await handleDeleteTask(env, user, taskId);
        }
      }

      return jsonResponse({ error: "API route not found." }, 404);
    };

    try {
      return withCors(await reply(), request);
    } catch (err) {
      console.error("Unhandled API error:", err);
      return withCors(jsonResponse({ error: "Internal server error." }, 500), request);
    }
  },
};