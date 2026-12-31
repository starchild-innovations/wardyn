import multer from "multer";
import type { NextFunction, Request, Response } from "express";
import path from "path";
import { randomUUID } from "crypto";
import { mkdirSync, existsSync, readdirSync, statSync, unlinkSync, readFileSync } from "fs";
import { execFile } from "child_process";
import type { Attachment } from "../types.js";
import { paths } from "../paths.js";

const UPLOADS_DIR = paths.uploads();
// Create at import time so safeStatic's realpathSync in Gateway.ts can
// resolve the dir on a fresh install, before any upload has landed.
mkdirSync(UPLOADS_DIR, { recursive: true });
const MAX_FILE_SIZE = 30 * 1024 * 1024; // 30 MB
export const MAX_FILES = 10;
const UPLOAD_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours

const IMAGE_TYPES = new Set(["image/png", "image/jpeg", "image/gif", "image/webp"]);
const TEXT_TYPES = new Set([
  "text/plain", "text/csv", "text/markdown", "text/html", "text/css",
  "application/json", "application/xml", "text/xml",
]);
const TEXT_EXTENSIONS = new Set([
  ".txt", ".csv", ".md", ".json", ".xml", ".html", ".css",
  ".js", ".ts", ".jsx", ".tsx", ".py", ".go", ".rs", ".java",
  ".c", ".cpp", ".h", ".hpp", ".rb", ".php", ".sh", ".bash",
  ".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf", ".env",
  ".sql", ".graphql", ".proto", ".log", ".gitignore", ".dockerignore",
]);

const ALLOWED_EXTENSIONS = new Set([
  ...TEXT_EXTENSIONS,
  ".png", ".jpg", ".jpeg", ".gif", ".webp",
  ".pdf",
  ".zip", ".tar", ".gz",
  ".doc", ".docx", ".xls", ".xlsx", ".pptx",
]);

function ensureDir() {
  mkdirSync(UPLOADS_DIR, { recursive: true });
}

/**
 * A file's name as it is stored and as the model is told. The name is whatever
 * the sender chose, so it is cut down to one short line: letters, digits,
 * spaces and `. _ - ( )` stay, anything else (line breaks, brackets, quotes,
 * slashes, invisible characters) becomes "_", and it cannot pass for the
 * "--- File ---" lines around its content.
 */
export function safeFileName(original: string): string {
  const ext = path.extname(original).toLowerCase().replace(/[^a-z0-9.]/g, "").slice(0, 12);
  const base = path.basename(original.replace(/\\/g, "/"));
  let stem = (ext && base.toLowerCase().endsWith(ext) ? base.slice(0, -ext.length) : base)
    .normalize("NFC")
    .replace(/[^\p{L}\p{M}\p{N} ._()-]/gu, "_")
    .replace(/-{2,}/g, "-").replace(/_{2,}/g, "_").replace(/\.{2,}/g, ".").replace(/ {2,}/g, " ")
    .replace(/^[ .]+|[ .]+$/g, "");
  // File systems count bytes, and allow 255 with the id in front.
  const letters = [...stem];
  while (Buffer.byteLength(letters.join("")) > 120) letters.pop();
  stem = letters.join("").trim();
  return (stem || "file") + ext;
}

const ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Stored as "<id>_<name>", so the name is still known when the message that uses the file arrives. */
function splitStored(fileName: string): { id: string; name: string } {
  return { id: fileName.slice(0, 36), name: fileName.charAt(36) === "_" ? fileName.slice(37) : fileName };
}

const storage = multer.diskStorage({
  destination: (_req, _file, cb) => {
    ensureDir();
    cb(null, UPLOADS_DIR);
  },
  filename: (_req, file, cb) => {
    cb(null, `${randomUUID()}_${safeFileName(file.originalname)}`);
  },
});

class UploadRefused extends Error {}

/** Answers an upload that was refused with the reason. Goes right after `upload` in the route. */
export function uploadErrorHandler(err: any, _req: Request, res: Response, next: NextFunction) {
  if (err instanceof UploadRefused) return res.status(415).json({ ok: false, error: err.message });
  if (err instanceof multer.MulterError) {
    if (err.code === "LIMIT_FILE_SIZE") {
      return res.status(413).json({ ok: false, error: `A file is larger than ${MAX_FILE_SIZE / 1024 / 1024} MB.` });
    }
    // multer reports one file too many as an unexpected "files" field.
    if (err.code === "LIMIT_FILE_COUNT" || (err.code === "LIMIT_UNEXPECTED_FILE" && err.field === "files")) {
      return res.status(400).json({ ok: false, error: `At most ${MAX_FILES} files can be uploaded at once.` });
    }
    return res.status(400).json({ ok: false, error: `The upload could not be read: ${err.message}.` });
  }
  next(err);
}

function fileFilter(_req: any, file: Express.Multer.File, cb: multer.FileFilterCallback) {
  const ext = path.extname(file.originalname).toLowerCase();
  if (!ALLOWED_EXTENSIONS.has(ext)) {
    cb(new UploadRefused(ext
      ? `Files of type ${ext.replace(/[^a-z0-9.]/g, "").slice(0, 12)} cannot be uploaded: "${safeFileName(file.originalname)}".`
      : `A file needs an ending such as .txt or .pdf: "${safeFileName(file.originalname)}" has none.`));
    return;
  }
  cb(null, true);
}

export const upload = multer({
  storage,
  limits: { fileSize: MAX_FILE_SIZE },
  fileFilter,
  defParamCharset: "utf8", // browsers send file names as UTF-8
});

export function fileToAttachment(file: Express.Multer.File): Attachment {
  return {
    ...splitStored(file.filename),
    mimeType: file.mimetype,
    path: file.path,
    size: file.size,
  };
}

export function isImageAttachment(att: Attachment): boolean {
  return IMAGE_TYPES.has(att.mimeType);
}

export function isTextAttachment(att: Attachment): boolean {
  if (TEXT_TYPES.has(att.mimeType)) return true;
  const ext = path.extname(att.name).toLowerCase();
  return TEXT_EXTENSIONS.has(ext);
}

/**
 * Read an attachment's content for inlining into LLM messages.
 * Images → base64 data URI. Text/PDF/DOCX → extracted text string.
 * Other binary files → file reference with full path so skills can access them.
 */
export async function readAttachmentContent(att: Attachment): Promise<{ type: "image"; mimeType: string; base64: string } | { type: "text"; content: string } | { type: "file"; description: string }> {
  const MAX_INLINE = 100_000; // ~100k chars

  if (isImageAttachment(att)) {
    const buf = readFileSync(att.path);
    return { type: "image", mimeType: att.mimeType, base64: buf.toString("base64") };
  }
  if (isTextAttachment(att)) {
    const content = readFileSync(att.path, "utf8");
    if (content.length > MAX_INLINE) {
      return { type: "text", content: content.slice(0, MAX_INLINE) + `\n\n[... truncated, ${att.size} bytes total]` };
    }
    return { type: "text", content };
  }

  // PDF — extract text at upload time so the agent gets readable content immediately
  if (att.name.toLowerCase().endsWith(".pdf") || att.mimeType === "application/pdf") {
    try {
      let text = await extractPdfText(att.path);
      if (text.trim().length > 0) {
        if (text.length > MAX_INLINE) {
          text = text.slice(0, MAX_INLINE) + `\n\n[... truncated, full PDF is ${att.size} bytes]`;
        }
        return { type: "text", content: text };
      }
    } catch { /* fall through to file reference */ }
  }

  // DOCX — extract text using mammoth
  if (att.name.toLowerCase().endsWith(".docx") || att.mimeType === "application/vnd.openxmlformats-officedocument.wordprocessingml.document") {
    try {
      let text = await extractDocxText(att.path);
      if (text.trim().length > 0) {
        if (text.length > MAX_INLINE) {
          text = text.slice(0, MAX_INLINE) + `\n\n[... truncated, full document is ${att.size} bytes]`;
        }
        return { type: "text", content: text };
      }
    } catch { /* fall through to file reference */ }
  }

  // Fallback for other binary files — provide full absolute path for skill access
  const absPath = path.resolve(att.path).replace(/\\/g, "/");
  return { type: "file", description: `[Uploaded file: ${att.name} (${(att.size / 1024).toFixed(1)} KB, ${att.mimeType}). Full path: ${absPath}. Use this exact path to read/process this file with tools.]` };
}

/**
 * Clean up uploads older than TTL.
 */
export function cleanExpiredUploads(): void {
  ensureDir();
  const now = Date.now();
  try {
    const files = readdirSync(UPLOADS_DIR);
    for (const f of files) {
      const fp = path.join(UPLOADS_DIR, f);
      try {
        const stat = statSync(fp);
        if (now - stat.mtimeMs > UPLOAD_TTL_MS) {
          unlinkSync(fp);
        }
      } catch {}
    }
  } catch {}
}

export function getAttachmentById(id: string): Attachment | null {
  if (!ID.test(id)) return null;
  ensureDir();
  const files = readdirSync(UPLOADS_DIR);
  const match = files.find(f => f.startsWith(id));
  if (!match) return null;
  const fp = path.join(UPLOADS_DIR, match);
  const stat = statSync(fp);
  const ext = path.extname(match).toLowerCase();
  const mimeMap: Record<string, string> = {
    ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg",
    ".gif": "image/gif", ".webp": "image/webp", ".pdf": "application/pdf",
    ".json": "application/json", ".csv": "text/csv", ".txt": "text/plain",
    ".md": "text/markdown", ".html": "text/html",
  };
  return {
    id,
    name: splitStored(match).name,
    mimeType: mimeMap[ext] || "application/octet-stream",
    path: fp,
    size: stat.size,
  };
}

/* ────────────────────── document extraction helpers ────────────────────── */

/** Extract text from PDF using pdf-parse (pure JS), with pdftotext/python fallbacks */
async function extractPdfText(filePath: string): Promise<string> {
  // Strategy 1: pdf-parse v2 (pure JS — works on all platforms, no external tools)
  try {
    const { PDFParse, VerbosityLevel } = await import("pdf-parse");
    const buf = readFileSync(filePath);
    const parser = new PDFParse({ data: new Uint8Array(buf), verbosity: VerbosityLevel.ERRORS });
    const result = await parser.getText();
    await parser.destroy();
    if (result.text?.trim()) return result.text;
  } catch { /* pdf-parse failed */ }

  // Strategy 2: pdftotext (poppler-utils) if installed
  try {
    const text = await runExtractCmd("pdftotext", ["-layout", filePath, "-"]);
    if (text.trim()) return text;
  } catch { /* not available */ }

  // Strategy 3: python pypdf / PyPDF2
  const script = `
import sys
try:
    from pypdf import PdfReader
except ImportError:
    from PyPDF2 import PdfReader
reader = PdfReader(sys.argv[1])
for page in reader.pages:
    text = page.extract_text()
    if text:
        print(text)
`;
  for (const py of ["python3", "python"]) {
    try {
      const text = await runExtractCmd(py, ["-c", script, filePath]);
      if (text.trim()) return text;
    } catch { /* not available */ }
  }

  return "";
}

/** Extract text from DOCX using mammoth */
async function extractDocxText(filePath: string): Promise<string> {
  try {
    const m = await import("mammoth");
    const mammoth = m.default || m;
    const result = await mammoth.extractRawText({ path: filePath });
    return result.value;
  } catch { /* mammoth not available */ }

  // Fallback: try python-docx
  const script = `
import sys, docx
doc = docx.Document(sys.argv[1])
for para in doc.paragraphs:
    print(para.text)
`;
  for (const py of ["python3", "python"]) {
    try {
      const text = await runExtractCmd(py, ["-c", script, filePath]);
      if (text.trim()) return text;
    } catch { /* not available */ }
  }

  return "";
}

function runExtractCmd(cmd: string, args: string[]): Promise<string> {
  return new Promise((resolve, reject) => {
    execFile(cmd, args, { timeout: 30_000, maxBuffer: 10 * 1024 * 1024 }, (err, stdout, stderr) => {
      if (err) return reject(new Error(stderr?.trim() || err.message));
      resolve(stdout);
    });
  });
}

export { UPLOADS_DIR };
