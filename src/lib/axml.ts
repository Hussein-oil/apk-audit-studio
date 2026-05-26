// Android Binary XML (AXML) parser.
// Spec: https://android.googlesource.com/platform/frameworks/base/+/master/libs/androidfw/include/androidfw/ResourceTypes.h

const CHUNK_STRING_POOL      = 0x0001;
const CHUNK_XML              = 0x0003;
const CHUNK_XML_START_NS     = 0x0100;
const CHUNK_XML_END_NS       = 0x0101;
const CHUNK_XML_START_ELEMENT = 0x0102;
const CHUNK_XML_END_ELEMENT  = 0x0103;
const CHUNK_XML_CDATA        = 0x0104;

// Res_value dataType codes
const TYPE_STRING      = 0x03;
const TYPE_FLOAT       = 0x04;
const TYPE_INT_DEC     = 0x10;
const TYPE_INT_HEX     = 0x11;
const TYPE_INT_BOOLEAN = 0x12;
const TYPE_REFERENCE   = 0x01;

export class AxmlParseError extends Error {
  constructor(msg: string) {
    super(msg);
    this.name = "AxmlParseError";
  }
}

// ── String pool ─────────────────────────────────────────────────────────────

function decodePoolString(raw: Uint8Array, pos: number, isUtf8: boolean): string {
  if (isUtf8) {
    let p = pos;
    // UTF-16 char count: 1 byte, or 2 bytes if high-bit is set
    let charLen = raw[p++];
    if (charLen & 0x80) charLen = ((charLen & 0x7f) << 8) | raw[p++];
    // UTF-8 byte count: same encoding
    let byteLen = raw[p++];
    if (byteLen & 0x80) byteLen = ((byteLen & 0x7f) << 8) | raw[p++];
    return new TextDecoder("utf-8").decode(raw.subarray(p, p + byteLen));
  } else {
    let p = pos;
    let charLen = raw[p] | (raw[p + 1] << 8);
    p += 2;
    // High-bit signals a surrogate-pair-extended length (rare)
    if (charLen & 0x8000) {
      charLen = ((charLen & 0x7fff) << 16) | (raw[p] | (raw[p + 1] << 8));
      p += 2;
    }
    return new TextDecoder("utf-16le").decode(raw.subarray(p, p + charLen * 2));
  }
}

function parseStringPool(view: DataView, raw: Uint8Array, chunkStart: number): string[] {
  // ResStringPool_header fields (after the 8-byte ResChunk_header):
  //   +8  stringCount
  //   +12 styleCount
  //   +16 flags  (0x100 = UTF8)
  //   +20 stringsStart  (offset from chunkStart to string data)
  //   +24 stylesStart
  // String-offset array starts right after the header (at chunkStart + headerSize).
  const headerSize  = view.getUint16(chunkStart + 2, true);
  const stringCount = view.getUint32(chunkStart + 8, true);
  const flags       = view.getUint32(chunkStart + 16, true);
  const stringsStart = view.getUint32(chunkStart + 20, true);
  const isUtf8      = (flags & 0x100) !== 0;

  const strings: string[] = [];
  for (let i = 0; i < stringCount; i++) {
    const relOffset = view.getUint32(chunkStart + headerSize + i * 4, true);
    strings.push(decodePoolString(raw, chunkStart + stringsStart + relOffset, isUtf8));
  }
  return strings;
}

// ── Value resolution ─────────────────────────────────────────────────────────

function poolStr(pool: string[], ref: number): string {
  if (ref === 0xffffffff || ref < 0 || ref >= pool.length) return "";
  return pool[ref];
}

function resolveValue(
  pool: string[],
  dataType: number,
  data: number,
  rawRef: number,
): string {
  switch (dataType) {
    case TYPE_STRING:
      return poolStr(pool, data);
    case TYPE_INT_BOOLEAN:
      return data !== 0 ? "true" : "false";
    case TYPE_INT_DEC:
      return String(data >>> 0);
    case TYPE_INT_HEX:
      return `0x${(data >>> 0).toString(16)}`;
    case TYPE_REFERENCE:
      return `@0x${(data >>> 0).toString(16)}`;
    case TYPE_FLOAT: {
      const buf = new ArrayBuffer(4);
      new DataView(buf).setUint32(0, data, true);
      return String(new DataView(buf).getFloat32(0, true));
    }
    default:
      return rawRef !== 0xffffffff ? poolStr(pool, rawRef) : `0x${(data >>> 0).toString(16)}`;
  }
}

function esc(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

// ── Public API ───────────────────────────────────────────────────────────────

/**
 * Parse Android Binary XML (AXML) bytes and return a UTF-8 XML string.
 * Handles both UTF-8 and UTF-16LE string pools.
 */
export function parseAxml(data: Uint8Array): string {
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);

  const fileType = view.getUint16(0, true);
  if (fileType !== CHUNK_XML) {
    throw new AxmlParseError(
      `Not an AXML file — expected magic 0x0003, got 0x${fileType.toString(16)}`,
    );
  }
  const fileSize = view.getUint32(4, true);

  let pool: string[] = [];
  // Maps namespace URI → declared prefix (e.g. "http://...android..." → "android")
  const nsMap   = new Map<string, string>();
  // URIs already emitted as xmlns:xxx= in the output
  const nsEmitted = new Set<string>();

  const lines: string[] = ['<?xml version="1.0" encoding="utf-8"?>'];
  let depth = 0;
  let off   = 8; // skip file-level ResChunk_header (8 bytes)

  while (off < fileSize && off + 8 <= data.length) {
    const type      = view.getUint16(off, true);
    const chunkSize = view.getUint32(off + 4, true);
    if (chunkSize === 0) break;

    switch (type) {
      case CHUNK_STRING_POOL: {
        pool = parseStringPool(view, data, off);
        break;
      }

      case CHUNK_XML_START_NS: {
        // ResXMLTree_namespaceExt: prefix(+16), uri(+20) — relative to chunk start
        const prefix = poolStr(pool, view.getUint32(off + 16, true));
        const uri    = poolStr(pool, view.getUint32(off + 20, true));
        if (prefix && uri) nsMap.set(uri, prefix);
        break;
      }

      case CHUNK_XML_END_NS:
        // We keep nsMap intact so attribute prefixes still resolve after end-ns.
        break;

      case CHUNK_XML_START_ELEMENT: {
        // ResXMLTree_node base (16 bytes): type(2)+hdrSize(2)+size(4)+line(4)+comment(4)
        // ResXMLTree_attrExt starts at off+16:
        //   ns(4), name(4), attributeStart(2), attributeSize(2),
        //   attributeCount(2), idIndex(2), classIndex(2), styleIndex(2)
        const attrExtBase  = off + 16;
        const elemNsRef    = view.getUint32(attrExtBase,     true);
        const elemNameRef  = view.getUint32(attrExtBase + 4, true);
        const attrStart    = view.getUint16(attrExtBase + 8, true); // rel. to attrExtBase
        const attrCount    = view.getUint16(attrExtBase + 12, true);

        const elemNs   = poolStr(pool, elemNsRef);
        const elemName = poolStr(pool, elemNameRef);
        const tag      = elemNs ? `${nsMap.get(elemNs) ?? "ns"}:${elemName}` : elemName;

        const attrs: string[] = [];

        // Emit any namespace declarations not yet in the output
        for (const [uri, prefix] of nsMap) {
          if (!nsEmitted.has(uri)) {
            attrs.push(`xmlns:${prefix}="${esc(uri)}"`);
            nsEmitted.add(uri);
          }
        }

        // Each ResXMLTree_attribute is 20 bytes:
        //   ns(4), name(4), rawValue(4), value.size(2), value.res0(1),
        //   value.dataType(1), value.data(4)
        let ap = attrExtBase + attrStart;
        for (let i = 0; i < attrCount; i++) {
          const aNsRef  = view.getUint32(ap,      true);
          const aNameRef = view.getUint32(ap + 4,  true);
          const rawRef  = view.getUint32(ap + 8,   true);
          const valType = view.getUint8 (ap + 15);
          const valData = view.getUint32(ap + 16,  true);

          const aNs   = poolStr(pool, aNsRef);
          const aName = poolStr(pool, aNameRef);
          const pfx   = aNs ? (nsMap.get(aNs) ?? "ns") + ":" : "";
          const val   = resolveValue(pool, valType, valData, rawRef);
          attrs.push(`${pfx}${aName}="${esc(val)}"`);
          ap += 20;
        }

        const pad = "  ".repeat(depth);
        lines.push(`${pad}<${tag}${attrs.length ? " " + attrs.join(" ") : ""}>`);
        depth++;
        break;
      }

      case CHUNK_XML_END_ELEMENT: {
        depth--;
        const nsRef   = view.getUint32(off + 16, true);
        const nameRef = view.getUint32(off + 20, true);
        const ns      = poolStr(pool, nsRef);
        const name    = poolStr(pool, nameRef);
        const tag     = ns ? `${nsMap.get(ns) ?? "ns"}:${name}` : name;
        lines.push(`${"  ".repeat(depth)}</${tag}>`);
        break;
      }

      case CHUNK_XML_CDATA: {
        const textRef = view.getUint32(off + 16, true);
        const text    = poolStr(pool, textRef).trim();
        if (text) lines.push("  ".repeat(depth) + esc(text));
        break;
      }
    }

    off += chunkSize;
  }

  return lines.join("\n");
}
