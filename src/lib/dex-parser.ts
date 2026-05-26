// DEX binary format parser.
// Spec: https://source.android.com/docs/core/runtime/dex-format

export class DexParseError extends Error {
  constructor(msg: string) {
    super(msg);
    this.name = "DexParseError";
  }
}

// DEX header field offsets (all uint32, little-endian)
const OFF_STRING_IDS_SIZE = 0x38;
const OFF_STRING_IDS_OFF  = 0x3c;

// DEX magic: 64 65 78 0A ('dex\n')
const MAGIC = [0x64, 0x65, 0x78, 0x0a] as const;

/** Decode an unsigned LEB128 integer. Returns [value, bytesConsumed]. */
function readUleb128(data: Uint8Array, offset: number): [number, number] {
  let value = 0;
  let shift = 0;
  let i     = 0;
  while (offset + i < data.length) {
    const b = data[offset + i++];
    value |= (b & 0x7f) << shift;
    shift += 7;
    if (!(b & 0x80)) break;
    if (shift > 35) throw new DexParseError("Malformed ULEB128 — value exceeds 5 bytes");
  }
  return [value, i];
}

export interface DexInfo {
  /** Decoded string pool extracted from this DEX file. */
  strings: string[];
  /** Version tag from magic bytes, e.g. "035". */
  version: string;
  /** Total strings declared in the header. */
  stringCount: number;
}

/**
 * Parse a DEX file and extract its entire string pool.
 *
 * Each string_data_item begins with a ULEB128 UTF-16 character count,
 * followed by MUTF-8 bytes terminated by 0x00.  We decode with UTF-8
 * (a compatible superset for all BMP characters that appear in practice).
 */
export function parseDex(data: Uint8Array): DexInfo {
  if (data.length < 112) {
    throw new DexParseError(`File too small (${data.length} bytes) to be a valid DEX`);
  }

  // Validate magic
  for (let i = 0; i < 4; i++) {
    if (data[i] !== MAGIC[i]) {
      throw new DexParseError(
        `Invalid DEX magic at byte ${i}: expected 0x${MAGIC[i].toString(16)}, got 0x${data[i].toString(16)}`,
      );
    }
  }

  // Version string is bytes 4-6 followed by 0x00
  const version = String.fromCharCode(data[4], data[5], data[6]);

  const view           = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const stringIdsSize  = view.getUint32(OFF_STRING_IDS_SIZE, true);
  const stringIdsOff   = view.getUint32(OFF_STRING_IDS_OFF,  true);

  if (stringIdsSize === 0) return { strings: [], version, stringCount: 0 };

  const tableEnd = stringIdsOff + stringIdsSize * 4;
  if (tableEnd > data.length) {
    throw new DexParseError(
      `String-IDs table (${tableEnd} bytes) extends past EOF (${data.length} bytes)`,
    );
  }

  const decoder = new TextDecoder("utf-8", { fatal: false });
  const strings: string[] = [];

  for (let i = 0; i < stringIdsSize; i++) {
    const strDataOff = view.getUint32(stringIdsOff + i * 4, true);
    if (strDataOff >= data.length) {
      strings.push("");
      continue;
    }

    // Skip the ULEB128 UTF-16 length prefix — we delimit by the null terminator instead
    const [, consumed] = readUleb128(data, strDataOff);
    let pos = strDataOff + consumed;

    // Scan for null terminator (MUTF-8 strings are null-terminated)
    const start = pos;
    while (pos < data.length && data[pos] !== 0) pos++;

    strings.push(decoder.decode(data.subarray(start, pos)));
  }

  return { strings, version, stringCount: stringIdsSize };
}
