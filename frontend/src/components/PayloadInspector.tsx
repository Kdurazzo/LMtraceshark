// Copyright 2026 TraceShark Contributors
// SPDX-License-Identifier: Apache-2.0

import { useMemo, useState } from "react";
import type { SealedRecord } from "../types";

interface PayloadInspectorProps {
  record: SealedRecord | null;
}

type InspectorTab = "frame" | "raw" | "hex" | "seal";

function toHexDump(text: string, maxBytes = 1024): string {
  const bytes = new TextEncoder().encode(text);
  const len = Math.min(bytes.length, maxBytes);
  const lines: string[] = [];
  for (let offset = 0; offset < len; offset += 16) {
    const chunk = bytes.slice(offset, Math.min(offset + 16, len));
    const addr = offset.toString(16).padStart(6, "0");
    const hexParts: string[] = [];
    let ascii = "";
    for (let i = 0; i < 16; i++) {
      if (i < chunk.length) {
        const b = chunk[i];
        hexParts.push(b.toString(16).padStart(2, "0"));
        ascii += b >= 32 && b <= 126 ? String.fromCharCode(b) : ".";
      } else {
        hexParts.push("  ");
        ascii += " ";
      }
      if (i === 7) hexParts.push("");
    }
    lines.push(`${addr}  ${hexParts.join(" ")}  |${ascii}|`);
  }
  if (bytes.length > maxBytes) {
    lines.push(`... (${bytes.length - maxBytes} additional bytes omitted from preview)`);
  }
  return lines.join("\n");
}

export function PayloadInspector({ record }: PayloadInspectorProps) {
  const [tab, setTab] = useState<InspectorTab>("frame");

  const content = useMemo(() => {
    if (!record) return "";
    if (tab === "frame") {
      return JSON.stringify(record.frame, null, 2);
    }
    if (tab === "raw") {
      return record.frame.raw_payload
        ? JSON.stringify(record.frame.raw_payload, null, 2)
        : "// No raw upstream wire payload attached to this frame.";
    }
    if (tab === "seal") {
      return JSON.stringify(
        {
          seq: record.seq,
          sealed_at: record.sealed_at,
          prev_hash: record.prev_hash,
          payload_hash: record.payload_hash,
          record_hash: record.record_hash,
          signature: record.signature,
          signer_key_id: record.signer_key_id,
          algorithm: "SHA-256 hash chain + Ed25519 detached signature",
        },
        null,
        2,
      );
    }
    return toHexDump(JSON.stringify(record));
  }, [record, tab]);

  return (
    <div className="pane">
      <div className="pane-header">
        <span className="pane-title">Pane 3 · Payload, Bytes &amp; Cryptographic Seal</span>
        <div className="subtabs">
          <button
            className={`subtab ${tab === "frame" ? "active" : ""}`}
            onClick={() => setTab("frame")}
          >
            Canonical Frame
          </button>
          <button
            className={`subtab ${tab === "raw" ? "active" : ""}`}
            onClick={() => setTab("raw")}
          >
            Wire Payload (Redacted)
          </button>
          <button
            className={`subtab ${tab === "hex" ? "active" : ""}`}
            onClick={() => setTab("hex")}
          >
            Hex / ASCII
          </button>
          <button
            className={`subtab ${tab === "seal" ? "active" : ""}`}
            onClick={() => setTab("seal")}
          >
            Immutable Seal
          </button>
        </div>
      </div>

      <div className="pane-body">
        {!record ? (
          <div className="empty-state" style={{ padding: 18 }}>
            No frame selected.
          </div>
        ) : (
          <pre className="hex-dump">{content}</pre>
        )}
      </div>
    </div>
  );
}
