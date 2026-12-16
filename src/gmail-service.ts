import { randomBytes } from "node:crypto";
import { google, gmail_v1 } from "googleapis";

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/** Gmail rejects messages larger than 25 MB; attachments are checked against it. */
export const MAX_ATTACHMENTS_BYTES = 25 * 1024 * 1024;

/** A file to attach to an outgoing message: either `data` (bytes the server already has) or `content`. */
export interface OutgoingAttachment {
  filename: string;
  /** Raw bytes, e.g. fetched from another Gmail message. Takes precedence over `content`. */
  data?: Buffer;
  /** File content: base64 (default) or plain UTF-8 text when encoding = "text". */
  content?: string;
  encoding?: "base64" | "text";
  /** MIME type; guessed from the file extension when omitted. */
  mimeType?: string;
}

/** An attachment found on a received message. */
export interface AttachmentInfo {
  /** Stable id of the MIME part (e.g. "1", "0.2"); use it with get_attachment. */
  partId: string;
  filename: string;
  mimeType: string;
  size: number;
  /** True when the part is shown inside the body (Content-ID / inline), e.g. a logo. */
  inline: boolean;
}

export interface DownloadedAttachment {
  partId: string;
  filename: string;
  mimeType: string;
  size: number;
  data: Buffer;
}

export interface EmailSummary {
  id: string;
  threadId: string;
  subject: string;
  from: string;
  date: string;
  snippet: string;
  labelIds: string[];
}

export interface EmailDetail {
  id: string;
  threadId: string;
  subject: string;
  from: string;
  to: string;
  date: string;
  snippet: string;
  body: string;
  /** Whether `body` is plain text or the raw HTML of an HTML-only message. */
  bodyFormat: "text" | "html";
  labelIds: string[];
  headers: Record<string, string>;
  unsubscribeLinks: string[];
  attachments: AttachmentInfo[];
}

export interface UnsubscribeResult {
  success: boolean;
  method: "header-mailto" | "header-http" | "body-link" | "none";
  detail: string;
}

export interface OutgoingMessage {
  to: string[];
  cc?: string[];
  bcc?: string[];
  subject: string;
  body: string;
  /** Gmail thread to attach the message to (replies/forwards). */
  threadId?: string;
  /** Message-ID header of the message being replied to. */
  inReplyTo?: string;
  /** References header chain for threading. */
  references?: string;
  /** Files to attach. */
  attachments?: OutgoingAttachment[];
}

export interface SentMessage {
  id: string;
  threadId: string;
}

export interface DraftInfo {
  draftId: string;
  messageId: string;
  threadId: string;
}

// ---------------------------------------------------------------------------
// Pure helpers for composing messages (exported for testing)
// ---------------------------------------------------------------------------

/** Strip CR/LF so a user-supplied value cannot inject extra MIME headers. */
function headerSafe(value: string): string {
  return value.replace(/[\r\n]+/g, " ").trim();
}

/** RFC 2047 encode a header value if it contains non-ASCII characters. */
export function encodeHeaderValue(value: string): string {
  const clean = headerSafe(value);
  // eslint-disable-next-line no-control-regex
  if (/^[\x20-\x7e]*$/.test(clean)) return clean;
  return `=?UTF-8?B?${Buffer.from(clean, "utf8").toString("base64")}?=`;
}

const MIME_BY_EXT: Record<string, string> = {
  pdf: "application/pdf",
  txt: "text/plain",
  csv: "text/csv",
  tsv: "text/tab-separated-values",
  html: "text/html",
  htm: "text/html",
  json: "application/json",
  xml: "application/xml",
  zip: "application/zip",
  "7z": "application/x-7z-compressed",
  rar: "application/vnd.rar",
  png: "image/png",
  jpg: "image/jpeg",
  jpeg: "image/jpeg",
  gif: "image/gif",
  webp: "image/webp",
  bmp: "image/bmp",
  svg: "image/svg+xml",
  tif: "image/tiff",
  tiff: "image/tiff",
  doc: "application/msword",
  docx: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
  xls: "application/vnd.ms-excel",
  xlsx: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
  ppt: "application/vnd.ms-powerpoint",
  pptx: "application/vnd.openxmlformats-officedocument.presentationml.presentation",
  rtf: "application/rtf",
  eml: "message/rfc822",
  ics: "text/calendar",
  mp3: "audio/mpeg",
  mp4: "video/mp4",
};

/** Guess a MIME type from a file name; falls back to application/octet-stream. */
export function guessMimeType(filename: string): string {
  const ext = filename.toLowerCase().match(/\.([a-z0-9]+)$/)?.[1] ?? "";
  return MIME_BY_EXT[ext] ?? "application/octet-stream";
}

/** Senders often label files as application/octet-stream; prefer the type the file name implies. */
export function effectiveMimeType(declared: string | null | undefined, filename: string | null | undefined): string {
  const d = (declared ?? "").trim().toLowerCase();
  if (d && d !== "application/octet-stream") return declared!;
  return guessMimeType(filename ?? "");
}

/** Keep only the base name and drop characters that would break a MIME header. */
function cleanFilename(name: string): string {
  const base = name.split(/[\\/]/).pop() ?? "";
  const clean = headerSafe(base).replace(/["]/g, "'");
  return clean || "attachment";
}

/** Turn an attachment's content into bytes, validating base64 input. */
export function decodeAttachmentContent(att: OutgoingAttachment): Buffer {
  if (att.data) return att.data;
  if (att.content === undefined) throw new Error(`Attachment "${att.filename}" has no content.`);
  if ((att.encoding ?? "base64") === "text") return Buffer.from(att.content, "utf8");
  // Accept data URLs and base64url as well as plain base64; ignore whitespace.
  let b64 = att.content.replace(/^data:[^,]*;base64,/i, "").replace(/\s+/g, "");
  b64 = b64.replace(/-/g, "+").replace(/_/g, "/");
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(b64)) {
    throw new Error(
      `Attachment "${att.filename}": content is not valid base64. Use encoding="text" for plain text content.`
    );
  }
  return Buffer.from(b64, "base64");
}

/** Base64 wrapped at 76 chars per RFC 2045, as one string (a large file has too many lines to spread). */
function wrapBase64(data: Buffer): string {
  return (data.toString("base64").match(/.{1,76}/g) ?? [""]).join("\r\n");
}

const HTML_ENTITIES: Record<string, string> = {
  amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " ", copy: "\u00a9", reg: "\u00ae", trade: "\u2122",
  ndash: "\u2013", mdash: "\u2014", hellip: "\u2026", bull: "\u2022", middot: "\u00b7", laquo: "\u00ab", raquo: "\u00bb",
  lsquo: "\u2018", rsquo: "\u2019", ldquo: "\u201c", rdquo: "\u201d", euro: "\u20ac", pound: "\u00a3", deg: "\u00b0",
  zwnj: "", zwj: "", shy: "",
};

function decodeEntities(text: string): string {
  return text.replace(/&(#x[0-9a-f]{1,6}|#\d{1,7}|[a-z]{2,8});/gi, (whole, ref: string) => {
    if (ref[0] === "#") {
      const code = /^#x/i.test(ref) ? parseInt(ref.slice(2), 16) : parseInt(ref.slice(1), 10);
      return code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : whole;
    }
    return HTML_ENTITIES[ref.toLowerCase()] ?? whole;
  });
}

const BLOCK_TAGS = new Set([
  "p", "div", "tr", "table", "ul", "ol", "h1", "h2", "h3", "h4", "h5", "h6",
  "blockquote", "section", "article", "header", "footer", "pre", "br",
]);

/**
 * Readable plain text from an HTML e-mail body (line breaks, lists, table cells
 * and link targets kept). A single forward scan: mail is untrusted input, and
 * backtracking regexes over a whole document can hang the server.
 */
export function htmlToText(html: string): string {
  const lower = html.toLowerCase();
  const out: string[] = [];
  let link: { target: string; start: number } | null = null;
  let pos = 0;

  while (pos < html.length) {
    const lt = html.indexOf("<", pos);
    if (lt !== pos) {
      out.push(decodeEntities(html.slice(pos, lt < 0 ? html.length : lt).replace(/\s+/g, " ")));
      if (lt < 0) break;
    }
    if (lower.startsWith("<!--", lt)) {
      const end = html.indexOf("-->", lt + 4);
      if (end < 0) break;
      pos = end + 3;
      continue;
    }
    const gt = html.indexOf(">", lt);
    if (gt < 0) break;
    pos = gt + 1;
    const tag = html.slice(lt + 1, Math.min(gt, lt + 8000));
    const name = tag.match(/^\/?([a-z][a-z0-9]*)/i)?.[1].toLowerCase() ?? "";
    const closing = tag[0] === "/";

    if (!closing && (name === "style" || name === "script" || name === "title")) {
      const end = lower.indexOf(`</${name}`, pos);
      if (end < 0) break;
      pos = end;
    } else if (name === "a") {
      if (link) {
        const label = out.slice(link.start).join("").trim();
        if (label && label.replace(/\/$/, "") !== link.target.replace(/\/$/, "")) out.push(` (${link.target})`);
        link = null;
      }
      if (!closing) {
        const m = tag.match(/\shref\s{0,5}=\s{0,5}(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))/i);
        const href = decodeEntities(m?.[1] ?? m?.[2] ?? m?.[3] ?? "").trim();
        if (/^(https?:|mailto:)/i.test(href)) link = { target: href.replace(/^mailto:/i, ""), start: out.length };
      }
    } else if (name === "li") {
      if (!closing) out.push("\n- ");
    } else if (name === "hr") {
      out.push("\n----------\n");
    } else if (name === "td" || name === "th") {
      if (closing) out.push(" ");
    } else if (BLOCK_TAGS.has(name)) {
      out.push("\n");
    }
  }

  return out
    .join("")
    .replace(/[^\S\n]+/g, " ")
    .replace(/ ?\n ?/g, "\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

/** Content-Type / Content-Disposition parameters for a file name (RFC 2047 + RFC 2231). */
function filenameParams(filename: string): { name: string; disposition: string } {
  const clean = cleanFilename(filename);
  // eslint-disable-next-line no-control-regex
  if (/^[\x20-\x7e]*$/.test(clean)) {
    return { name: `name="${clean}"`, disposition: `filename="${clean}"` };
  }
  const word = `=?UTF-8?B?${Buffer.from(clean, "utf8").toString("base64")}?=`;
  const star = encodeURIComponent(clean).replace(/['()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
  return {
    name: `name="${word}"`,
    disposition: `filename="${word}"; filename*=UTF-8''${star}`,
  };
}

/**
 * Build an RFC 2822 message and return it base64url-encoded, as required by
 * the Gmail API's `raw` field. Plain-text body, UTF-8, base64 transfer
 * encoding (safe for any content and line length). With attachments the
 * message becomes multipart/mixed: the text part first, then one part per file.
 */
export function buildRawMessage(msg: OutgoingMessage): string {
  const lines: string[] = [];
  const addr = (list?: string[]) => (list ?? []).map(headerSafe).filter(Boolean).join(", ");

  const to = addr(msg.to);
  if (!to) throw new Error("At least one recipient is required");
  lines.push(`To: ${to}`);
  const cc = addr(msg.cc);
  if (cc) lines.push(`Cc: ${cc}`);
  const bcc = addr(msg.bcc);
  if (bcc) lines.push(`Bcc: ${bcc}`);
  lines.push(`Subject: ${encodeHeaderValue(msg.subject)}`);
  if (msg.inReplyTo) lines.push(`In-Reply-To: ${headerSafe(msg.inReplyTo)}`);
  if (msg.references) lines.push(`References: ${headerSafe(msg.references)}`);
  lines.push("MIME-Version: 1.0");

  const files = (msg.attachments ?? []).map((att) => ({
    att,
    data: decodeAttachmentContent(att),
  }));
  const total = files.reduce((n, f) => n + f.data.length, 0);
  if (total > MAX_ATTACHMENTS_BYTES) {
    throw new Error(
      `Attachments total ${(total / 1048576).toFixed(1)} MB; Gmail's limit is 25 MB per message.`
    );
  }

  const bodyBase64 = wrapBase64(Buffer.from(msg.body, "utf8"));

  if (files.length === 0) {
    lines.push('Content-Type: text/plain; charset="UTF-8"');
    lines.push("Content-Transfer-Encoding: base64");
    lines.push("");
    lines.push(bodyBase64);
    return Buffer.from(lines.join("\r\n")).toString("base64url");
  }

  const boundary = `----=_Part_${randomBytes(12).toString("hex")}`;
  lines.push(`Content-Type: multipart/mixed; boundary="${boundary}"`);
  lines.push("");
  lines.push("This is a multi-part message in MIME format.");
  lines.push(`--${boundary}`);
  lines.push('Content-Type: text/plain; charset="UTF-8"');
  lines.push("Content-Transfer-Encoding: base64");
  lines.push("");
  lines.push(bodyBase64);

  for (const { att, data } of files) {
    const mime = headerSafe(att.mimeType || guessMimeType(att.filename));
    const p = filenameParams(att.filename);
    lines.push(`--${boundary}`);
    lines.push(`Content-Type: ${mime}; ${p.name}`);
    lines.push(`Content-Disposition: attachment; ${p.disposition}`);
    lines.push("Content-Transfer-Encoding: base64");
    lines.push("");
    lines.push(wrapBase64(data));
  }
  lines.push(`--${boundary}--`);
  lines.push("");

  return Buffer.from(lines.join("\r\n")).toString("base64url");
}

/** Extract bare email addresses from a header like `"Name" <a@b.c>, d@e.f`. */
export function parseAddresses(header: string | undefined): string[] {
  if (!header) return [];
  const out: string[] = [];
  for (const part of header.split(",")) {
    const m = part.match(/<([^>]+)>/) ?? part.match(/([^\s"<>,]+@[^\s"<>,]+)/);
    if (m) out.push(m[1].trim());
  }
  return out;
}

/**
 * Work out who a reply goes to. Honors Reply-To, drops our own address, and
 * de-duplicates case-insensitively.
 */
export function computeReplyRecipients(
  headers: Record<string, string>,
  selfEmail: string,
  replyAll: boolean
): { to: string[]; cc: string[] } {
  const self = selfEmail.toLowerCase();
  const seen = new Set<string>([self]);
  const uniq = (addrs: string[]) =>
    addrs.filter((a) => {
      const k = a.toLowerCase();
      if (seen.has(k)) return false;
      seen.add(k);
      return true;
    });

  const hdr = (name: string) =>
    Object.entries(headers).find(([k]) => k.toLowerCase() === name.toLowerCase())?.[1];

  const replyTarget = parseAddresses(hdr("Reply-To") || hdr("From"));
  const to = uniq(replyTarget);
  if (!replyAll) {
    return { to: to.length > 0 ? to : uniq(parseAddresses(hdr("From"))), cc: [] };
  }
  // Reply-all: original To + Cc go to Cc (minus self and the primary recipient)
  const cc = uniq([...parseAddresses(hdr("To")), ...parseAddresses(hdr("Cc"))]);
  return { to, cc };
}

/** Prefix a subject with Re:/Fwd: unless it already carries that prefix. */
export function prefixSubject(subject: string, prefix: "Re" | "Fwd"): string {
  const s = subject.trim();
  const re = prefix === "Re" ? /^(re|aw|sv)\s*:/i : /^(fwd?|wg|tr)\s*:/i;
  return re.test(s) ? s : `${prefix}: ${s}`;
}

// ---------------------------------------------------------------------------
// Gmail Service — one instance per access token (per session)
// ---------------------------------------------------------------------------

export class GmailService {
  private gmail: gmail_v1.Gmail;

  constructor(accessToken: string) {
    const auth = new google.auth.OAuth2();
    auth.setCredentials({ access_token: accessToken });
    this.gmail = google.gmail({ version: "v1", auth });
  }

  // -----------------------------------------------------------------------
  // list_emails
  // -----------------------------------------------------------------------

  async listEmails(
    query?: string,
    maxResults: number = 20
  ): Promise<EmailSummary[]> {
    const res = await this.gmail.users.messages.list({
      userId: "me",
      q: query || undefined,
      maxResults: Math.min(maxResults, 100),
    });

    const messageIds = res.data.messages ?? [];
    if (messageIds.length === 0) return [];

    // Fetch headers for each message in parallel (batched)
    const summaries = await Promise.all(
      messageIds.map((m) => this.getEmailSummary(m.id!))
    );

    return summaries;
  }

  private async getEmailSummary(messageId: string): Promise<EmailSummary> {
    const res = await this.gmail.users.messages.get({
      userId: "me",
      id: messageId,
      format: "metadata",
      metadataHeaders: ["Subject", "From", "Date"],
    });

    const headers = res.data.payload?.headers ?? [];
    const hdr = (name: string) =>
      headers.find((h) => h.name?.toLowerCase() === name.toLowerCase())
        ?.value ?? "";

    return {
      id: res.data.id!,
      threadId: res.data.threadId!,
      subject: hdr("Subject"),
      from: hdr("From"),
      date: hdr("Date"),
      snippet: res.data.snippet ?? "",
      labelIds: res.data.labelIds ?? [],
    };
  }

  // -----------------------------------------------------------------------
  // get_email
  // -----------------------------------------------------------------------

  async getEmail(messageId: string): Promise<EmailDetail> {
    const res = await this.gmail.users.messages.get({
      userId: "me",
      id: messageId,
      format: "full",
    });

    const headers = res.data.payload?.headers ?? [];
    const hdr = (name: string) =>
      headers.find((h) => h.name?.toLowerCase() === name.toLowerCase())
        ?.value ?? "";

    const headersMap: Record<string, string> = {};
    for (const h of headers) {
      if (h.name && h.value) headersMap[h.name] = h.value;
    }

    const { body, format: bodyFormat } = this.extractBody(res.data.payload ?? {});
    const unsubscribeLinks = this.parseUnsubscribeLinks(headersMap, body);
    const attachments = this.collectAttachmentParts(res.data.payload ?? {}).map((p) => ({
      partId: p.partId ?? "",
      filename: p.filename ?? "",
      mimeType: effectiveMimeType(p.mimeType, p.filename),
      size: p.body?.size ?? 0,
      inline: this.isInlinePart(p),
    }));

    return {
      id: res.data.id!,
      threadId: res.data.threadId!,
      subject: hdr("Subject"),
      from: hdr("From"),
      to: hdr("To"),
      date: hdr("Date"),
      snippet: res.data.snippet ?? "",
      body,
      bodyFormat,
      labelIds: res.data.labelIds ?? [],
      headers: headersMap,
      unsubscribeLinks,
      attachments,
    };
  }

  // -----------------------------------------------------------------------
  // get_attachment — download one attachment of a received message
  // -----------------------------------------------------------------------

  /**
   * Find an attachment by part id (stable, preferred), by file name, or by a
   * Gmail attachment id, and download its bytes. With no selector and a single
   * attachment on the message, that one is returned.
   */
  async getAttachment(
    messageId: string,
    selector: { partId?: string; filename?: string; attachmentId?: string }
  ): Promise<DownloadedAttachment> {
    const res = await this.gmail.users.messages.get({
      userId: "me",
      id: messageId,
      format: "full",
    });
    const parts = this.collectAttachmentParts(res.data.payload ?? {});
    if (parts.length === 0) throw new Error(`Message ${messageId} has no attachments.`);

    let part: gmail_v1.Schema$MessagePart | undefined;
    if (selector.partId) {
      part = parts.find((p) => p.partId === selector.partId);
    } else if (selector.filename) {
      const want = selector.filename.trim().toLowerCase();
      part = parts.find((p) => (p.filename ?? "").toLowerCase() === want);
    } else if (selector.attachmentId) {
      part = parts.find((p) => p.body?.attachmentId === selector.attachmentId);
    } else if (parts.length === 1) {
      part = parts[0];
    } else {
      throw new Error(
        `Message ${messageId} has ${parts.length} attachments; pass part_id or filename. Available: ` +
          parts.map((p) => `${p.partId} "${p.filename}"`).join(", ")
      );
    }
    if (!part) {
      throw new Error(
        `Attachment not found on message ${messageId}. Available: ` +
          parts.map((p) => `${p.partId} "${p.filename}"`).join(", ")
      );
    }
    return this.downloadPart(messageId, part);
  }

  /** All attachments of a message with their bytes (used by forward). */
  private async downloadAllAttachments(messageId: string): Promise<DownloadedAttachment[]> {
    const res = await this.gmail.users.messages.get({
      userId: "me",
      id: messageId,
      format: "full",
    });
    const parts = this.collectAttachmentParts(res.data.payload ?? {});
    const total = parts.reduce((n, p) => n + (p.body?.size ?? 0), 0);
    if (total > MAX_ATTACHMENTS_BYTES) {
      throw new Error(
        `The original attachments total ${(total / 1048576).toFixed(1)} MB, over Gmail's 25 MB limit. ` +
          "Forward with include_attachments=false instead."
      );
    }
    const out: DownloadedAttachment[] = [];
    for (const p of parts) out.push(await this.downloadPart(messageId, p));
    return out;
  }

  private async downloadPart(
    messageId: string,
    part: gmail_v1.Schema$MessagePart
  ): Promise<DownloadedAttachment> {
    let data: Buffer;
    if (part.body?.data) {
      data = Buffer.from(part.body.data, "base64url");
    } else if (part.body?.attachmentId) {
      const att = await this.gmail.users.messages.attachments.get({
        userId: "me",
        messageId,
        id: part.body.attachmentId,
      });
      data = Buffer.from(att.data.data ?? "", "base64url");
    } else {
      data = Buffer.alloc(0);
    }
    return {
      partId: part.partId ?? "",
      filename: part.filename ?? "",
      mimeType: effectiveMimeType(part.mimeType, part.filename),
      size: data.length,
      data,
    };
  }

  /** Every MIME part that carries a file (has a file name and content). */
  private collectAttachmentParts(payload: gmail_v1.Schema$MessagePart): gmail_v1.Schema$MessagePart[] {
    const out: gmail_v1.Schema$MessagePart[] = [];
    const walk = (p: gmail_v1.Schema$MessagePart) => {
      if (p.filename && (p.body?.attachmentId || p.body?.data)) out.push(p);
      for (const child of p.parts ?? []) walk(child);
    };
    walk(payload);
    return out;
  }

  private isInlinePart(part: gmail_v1.Schema$MessagePart): boolean {
    const h = (name: string) =>
      part.headers?.find((x) => x.name?.toLowerCase() === name)?.value ?? "";
    return /^\s*inline/i.test(h("content-disposition")) || h("content-id") !== "";
  }

  // -----------------------------------------------------------------------
  // archive_email — remove INBOX label
  // -----------------------------------------------------------------------

  async archiveEmail(messageId: string): Promise<{ success: boolean }> {
    await this.gmail.users.messages.modify({
      userId: "me",
      id: messageId,
      requestBody: {
        removeLabelIds: ["INBOX"],
      },
    });
    return { success: true };
  }

  // -----------------------------------------------------------------------
  // mark_as_read / mark_as_unread — toggle the UNREAD label
  // -----------------------------------------------------------------------

  async setRead(
    messageIds: string[],
    read: boolean
  ): Promise<{ success: boolean; modified: number }> {
    const ids = [...new Set(messageIds.map((id) => id.trim()).filter(Boolean))];
    if (ids.length === 0) throw new Error("At least one message ID is required");

    // batchModify accepts up to 1000 ids per call
    for (let i = 0; i < ids.length; i += 1000) {
      await this.gmail.users.messages.batchModify({
        userId: "me",
        requestBody: {
          ids: ids.slice(i, i + 1000),
          ...(read ? { removeLabelIds: ["UNREAD"] } : { addLabelIds: ["UNREAD"] }),
        },
      });
    }
    return { success: true, modified: ids.length };
  }

  // -----------------------------------------------------------------------
  // apply_label — create if needed, then apply
  // -----------------------------------------------------------------------

  async applyLabel(
    messageId: string,
    labelName: string
  ): Promise<{ success: boolean; labelId: string }> {
    const labelId = await this.getOrCreateLabel(labelName);

    await this.gmail.users.messages.modify({
      userId: "me",
      id: messageId,
      requestBody: {
        addLabelIds: [labelId],
      },
    });

    return { success: true, labelId };
  }

  // -----------------------------------------------------------------------
  // remove_label — strip a label by name from one or more messages
  // -----------------------------------------------------------------------

  async removeLabel(
    messageIds: string[],
    labelName: string
  ): Promise<{ success: boolean; labelId: string | null; modified: number }> {
    const ids = [...new Set(messageIds.map((id) => id.trim()).filter(Boolean))];
    if (ids.length === 0) throw new Error("At least one message ID is required");

    const labelId = await this.findLabelId(labelName);
    if (!labelId) {
      // Nothing to remove — treat as a no-op rather than an error.
      return { success: true, labelId: null, modified: 0 };
    }

    for (let i = 0; i < ids.length; i += 1000) {
      await this.gmail.users.messages.batchModify({
        userId: "me",
        requestBody: { ids: ids.slice(i, i + 1000), removeLabelIds: [labelId] },
      });
    }
    return { success: true, labelId, modified: ids.length };
  }

  /** Resolve a label by name (case-insensitive) or by ID. Returns null if absent. */
  private async findLabelId(labelName: string): Promise<string | null> {
    const res = await this.gmail.users.labels.list({ userId: "me" });
    const labels = res.data.labels ?? [];
    const wanted = labelName.trim().toLowerCase();
    const match = labels.find(
      (l) => l.name?.toLowerCase() === wanted || l.id?.toLowerCase() === wanted
    );
    return match?.id ?? null;
  }

  private async getOrCreateLabel(labelName: string): Promise<string> {
    // Check existing labels
    const res = await this.gmail.users.labels.list({ userId: "me" });
    const existing = (res.data.labels ?? []).find(
      (l) => l.name?.toLowerCase() === labelName.toLowerCase()
    );
    if (existing) return existing.id!;

    // Create new label
    const created = await this.gmail.users.labels.create({
      userId: "me",
      requestBody: {
        name: labelName,
        labelListVisibility: "labelShow",
        messageListVisibility: "show",
      },
    });
    return created.data.id!;
  }

  // -----------------------------------------------------------------------
  // unsubscribe_email
  // -----------------------------------------------------------------------

  async unsubscribeEmail(messageId: string): Promise<UnsubscribeResult> {
    const email = await this.getEmail(messageId);
    const listUnsubscribe = email.headers["List-Unsubscribe"] ?? "";

    // 1. Try HTTP link from List-Unsubscribe header
    const httpLinks = this.extractHttpLinks(listUnsubscribe);
    for (const link of httpLinks) {
      try {
        const resp = await fetch(link, {
          method: "GET",
          redirect: "follow",
          signal: AbortSignal.timeout(10000),
        });
        if (resp.ok) {
          return {
            success: true,
            method: "header-http",
            detail: `Successfully requested unsubscribe via header link: ${link}`,
          };
        }
      } catch {
        // Try next link
      }
    }

    // 2. Try POST to List-Unsubscribe with List-Unsubscribe-Post header
    const postHeader = email.headers["List-Unsubscribe-Post"];
    if (postHeader && httpLinks.length > 0) {
      for (const link of httpLinks) {
        try {
          const resp = await fetch(link, {
            method: "POST",
            headers: { "Content-Type": "application/x-www-form-urlencoded" },
            body: postHeader,
            redirect: "follow",
            signal: AbortSignal.timeout(10000),
          });
          if (resp.ok) {
            return {
              success: true,
              method: "header-http",
              detail: `Successfully POSTed unsubscribe via RFC 8058: ${link}`,
            };
          }
        } catch {
          // Try next
        }
      }
    }

    // 3. Try mailto from List-Unsubscribe header
    const mailtoMatch = listUnsubscribe.match(/mailto:([^>,\s]+)/i);
    if (mailtoMatch) {
      const mailtoAddr = mailtoMatch[1];
      try {
        await this.sendUnsubscribeMail(mailtoAddr);
        return {
          success: true,
          method: "header-mailto",
          detail: `Sent unsubscribe email to ${mailtoAddr}`,
        };
      } catch (err) {
        // Fall through
      }
    }

    // 4. Scan body for unsubscribe links
    const bodyLinks = this.extractUnsubscribeLinksFromBody(email.body);
    for (const link of bodyLinks) {
      try {
        const resp = await fetch(link, {
          method: "GET",
          redirect: "follow",
          signal: AbortSignal.timeout(10000),
        });
        if (resp.ok) {
          return {
            success: true,
            method: "body-link",
            detail: `Visited unsubscribe link found in email body: ${link}`,
          };
        }
      } catch {
        // Try next
      }
    }

    // 5. Nothing worked — return the links we found so Claude can inform the user
    const allLinks = [...httpLinks, ...bodyLinks];
    return {
      success: false,
      method: "none",
      detail:
        allLinks.length > 0
          ? `Could not auto-unsubscribe. Found these links the user can try manually:\n${allLinks.join("\n")}`
          : "No unsubscribe mechanism found in this email.",
    };
  }

  private async sendUnsubscribeMail(toAddress: string): Promise<void> {
    // Compose a minimal unsubscribe email
    const raw = Buffer.from(
      [
        `To: ${toAddress}`,
        `Subject: Unsubscribe`,
        `Content-Type: text/plain; charset="UTF-8"`,
        "",
        "Unsubscribe",
      ].join("\r\n")
    )
      .toString("base64url");

    await this.gmail.users.messages.send({
      userId: "me",
      requestBody: { raw },
    });
  }

  // -----------------------------------------------------------------------
  // batch_process — fetch structured data for Claude to decide on
  // -----------------------------------------------------------------------

  async batchProcess(
    query: string,
    maxResults: number = 20
  ): Promise<EmailSummary[]> {
    return this.listEmails(query, maxResults);
  }

  // -----------------------------------------------------------------------
  // send_message — send a new email immediately
  // -----------------------------------------------------------------------

  async sendMessage(msg: OutgoingMessage): Promise<SentMessage> {
    const res = await this.gmail.users.messages.send({
      userId: "me",
      requestBody: { raw: buildRawMessage(msg), threadId: msg.threadId },
    });
    return { id: res.data.id!, threadId: res.data.threadId! };
  }

  // -----------------------------------------------------------------------
  // create_draft — save without sending (optionally as a reply in a thread)
  // -----------------------------------------------------------------------

  async createDraft(msg: OutgoingMessage): Promise<DraftInfo> {
    const res = await this.gmail.users.drafts.create({
      userId: "me",
      requestBody: {
        message: { raw: buildRawMessage(msg), threadId: msg.threadId },
      },
    });
    return {
      draftId: res.data.id!,
      messageId: res.data.message?.id ?? "",
      threadId: res.data.message?.threadId ?? msg.threadId ?? "",
    };
  }

  // -----------------------------------------------------------------------
  // reply / forward — build a threaded message from an existing one
  // -----------------------------------------------------------------------

  /**
   * Compose a reply to `messageId`. Returns the OutgoingMessage so the caller
   * can either send it or save it as a draft.
   */
  async composeReply(
    messageId: string,
    body: string,
    selfEmail: string,
    replyAll: boolean
  ): Promise<OutgoingMessage> {
    const original = await this.getEmail(messageId);
    const { to, cc } = computeReplyRecipients(original.headers, selfEmail, replyAll);
    if (to.length === 0) {
      throw new Error(`Could not determine a reply recipient for message ${messageId}`);
    }

    const messageIdHeader = original.headers["Message-ID"] ?? original.headers["Message-Id"] ?? "";
    const references = [original.headers["References"], messageIdHeader]
      .filter(Boolean)
      .join(" ");

    return {
      to,
      cc,
      subject: prefixSubject(original.subject, "Re"),
      body,
      threadId: original.threadId,
      inReplyTo: messageIdHeader || undefined,
      references: references || undefined,
    };
  }

  async reply(
    messageId: string,
    body: string,
    selfEmail: string,
    replyAll: boolean,
    attachments?: OutgoingAttachment[]
  ): Promise<SentMessage> {
    const msg = await this.composeReply(messageId, body, selfEmail, replyAll);
    return this.sendMessage({ ...msg, attachments });
  }

  async forward(
    messageId: string,
    opts: {
      to: string[];
      cc?: string[];
      bcc?: string[];
      /** Text above the forwarded message, or the whole text when includeOriginalBody is false. */
      note?: string;
      /** Replaces "Fwd: <original subject>". */
      subject?: string;
      includeOriginalBody?: boolean;
      includeAttachments?: boolean;
      extraAttachments?: OutgoingAttachment[];
    }
  ): Promise<SentMessage & { subject: string; attachmentsForwarded: string[] }> {
    const { to, cc, bcc, note, includeOriginalBody = true, includeAttachments = true, extraAttachments = [] } = opts;
    const original = await this.getEmail(messageId);
    const originals = includeAttachments ? await this.downloadAllAttachments(messageId) : [];
    const attachments: OutgoingAttachment[] = [
      ...originals.map((a) => ({
        filename: a.filename,
        data: a.data,
        mimeType: a.mimeType,
      })),
      ...extraAttachments,
    ];
    if (!includeOriginalBody && !note?.trim() && attachments.length === 0) {
      throw new Error("Nothing to forward: the original text is excluded, there is no body and there are no attachments.");
    }
    const forwardedBlock = [
      "---------- Forwarded message ---------",
      `From: ${original.from}`,
      `Date: ${original.date}`,
      `Subject: ${original.subject}`,
      `To: ${original.to}`,
      "",
      original.bodyFormat === "html" ? htmlToText(original.body) : original.body,
    ].join("\n");
    const defaultSubject = prefixSubject(original.subject, "Fwd");
    const subject = opts.subject?.trim() || defaultSubject;

    const sent = await this.sendMessage({
      to,
      cc,
      bcc,
      subject,
      body: !includeOriginalBody ? note ?? "" : note ? `${note}\n\n${forwardedBlock}` : forwardedBlock,
      // Gmail threads by subject too, so a forward with its own subject starts a new conversation.
      threadId: subject === defaultSubject ? original.threadId : undefined,
      attachments,
    });
    return { ...sent, subject, attachmentsForwarded: attachments.map((a) => a.filename) };
  }

  // -----------------------------------------------------------------------
  // Helpers
  // -----------------------------------------------------------------------

  /** The message text: text/plain if there is any, else the HTML. Attached files (parts with a name) are skipped. */
  private extractBody(payload: gmail_v1.Schema$MessagePart): { body: string; format: "text" | "html" } {
    const isBody = (part: gmail_v1.Schema$MessagePart, mimeType: string) =>
      part.mimeType === mimeType && !part.filename && Boolean(part.body?.data);
    const text = (part: gmail_v1.Schema$MessagePart) =>
      Buffer.from(part.body!.data!, "base64url").toString("utf-8");

    for (const [mimeType, format] of [["text/plain", "text"], ["text/html", "html"]] as const) {
      const part = [payload, ...(payload.parts ?? [])].find((p) => isBody(p, mimeType));
      if (part) return { body: text(part), format };
    }
    // Recurse into nested multipart
    for (const part of payload.parts ?? []) {
      const result = this.extractBody(part);
      if (result.body) return result;
    }
    return { body: "", format: "text" };
  }

  private parseUnsubscribeLinks(
    headers: Record<string, string>,
    body: string
  ): string[] {
    const links: string[] = [];

    // From List-Unsubscribe header
    const listUnsub = headers["List-Unsubscribe"] ?? "";
    links.push(...this.extractHttpLinks(listUnsub));

    const mailtoMatch = listUnsub.match(/mailto:([^>,\s]+)/i);
    if (mailtoMatch) links.push(`mailto:${mailtoMatch[1]}`);

    // From body
    links.push(...this.extractUnsubscribeLinksFromBody(body));

    return [...new Set(links)];
  }

  private extractHttpLinks(text: string): string[] {
    const matches = text.match(/https?:\/\/[^>,\s<]+/gi);
    return matches ?? [];
  }

  private extractUnsubscribeLinksFromBody(body: string): string[] {
    const links: string[] = [];
    // Match href links near "unsubscribe" text
    const hrefPattern =
      /href\s*=\s*["']?(https?:\/\/[^"'\s>]+(?:unsubscribe|opt.?out|remove|manage.?preferences)[^"'\s>]*)["']?/gi;
    let match;
    while ((match = hrefPattern.exec(body)) !== null) {
      links.push(match[1]);
    }
    // Also match plain URLs with unsubscribe keywords
    const urlPattern =
      /(https?:\/\/\S+(?:unsubscribe|opt.?out|remove|manage.?preferences)\S*)/gi;
    while ((match = urlPattern.exec(body)) !== null) {
      if (!links.includes(match[1])) {
        links.push(match[1]);
      }
    }
    return [...new Set(links)];
  }
}
