// Copyright 2026 TraceShark Contributors
// SPDX-License-Identifier: Apache-2.0

import { useEffect, useMemo, useRef, useState } from "react";
import { api } from "../api";
import type { FieldDescriptor, FilterValidation } from "../types";

interface FilterBarProps {
  value: string;
  appliedFilter: string;
  onChange: (v: string) => void;
  onApply: (expr: string) => void;
  fields: FieldDescriptor[];
  matchedCount: number;
  scannedCount: number;
  evalUs: number;
}

const PRESETS: Array<{ label: string; expr: string }> = [
  { label: "All Frames", expr: "" },
  { label: "Reasoning Only", expr: "reasoning.present" },
  { label: "Deep Thinking (>1k tok)", expr: "tokens.reasoning > 1000" },
  { label: "Tools & Skills", expr: "tool.count > 0 || skill.count > 0" },
  { label: "Agent Handoffs", expr: "agent.handoff" },
  { label: "Errors & 429", expr: "error || tool.error" },
  { label: "Redacted Secrets", expr: "security.redactions > 0" },
  {
    label: "Anthropic + Gemini",
    expr: 'llm.provider in {"anthropic", "gemini"}',
  },
];

export function FilterBar({
  value,
  appliedFilter,
  onChange,
  onApply,
  fields,
  matchedCount,
  scannedCount,
  evalUs,
}: FilterBarProps) {
  const [validation, setValidation] = useState<FilterValidation>({ valid: true });
  const [showAc, setShowAc] = useState(false);
  const [acIndex, setAcIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    const trimmed = value.trim();
    if (!trimmed) {
      setValidation({ valid: true });
      return;
    }
    const timer = setTimeout(() => {
      api
        .validateFilter(trimmed)
        .then(setValidation)
        .catch(() => {});
    }, 120);
    return () => clearTimeout(timer);
  }, [value]);

  const currentWord = useMemo(() => {
    const parts = value.split(/[\s()!&|{}]+/);
    return (parts[parts.length - 1] ?? "").toLowerCase();
  }, [value]);

  const suggestions = useMemo(() => {
    if (!showAc || !currentWord) return [];
    return fields
      .filter(
        (f) =>
          f.name.toLowerCase().includes(currentWord) ||
          f.category.toLowerCase().includes(currentWord),
      )
      .slice(0, 8);
  }, [fields, currentWord, showAc]);

  const insertSuggestion = (fieldName: string) => {
    const idx = value.lastIndexOf(currentWord);
    const next =
      idx >= 0
        ? value.slice(0, idx) + fieldName + " "
        : `${value}${fieldName} `;
    onChange(next);
    setShowAc(false);
    inputRef.current?.focus();
  };

  const stateClass = !value.trim()
    ? ""
    : validation.valid
      ? "valid"
      : "invalid";

  return (
    <section className="filter-bar-wrap" aria-label="Display filter bar">
      <div className="filter-row">
        <div className={`filter-input-box ${stateClass}`}>
          <span className="filter-prefix">Display Filter</span>
          <input
            ref={inputRef}
            id="display-filter-input"
            className="filter-input"
            type="text"
            value={value}
            spellCheck={false}
            autoComplete="off"
            placeholder='Apply a Wireshark-style filter... e.g. llm.provider == "anthropic" && tokens.reasoning > 1000 && tool.name contains "kubectl"'
            onChange={(e) => {
              onChange(e.target.value);
              setShowAc(true);
              setAcIndex(0);
            }}
            onFocus={() => setShowAc(true)}
            onBlur={() => setTimeout(() => setShowAc(false), 160)}
            onKeyDown={(e) => {
              if (suggestions.length > 0 && showAc) {
                if (e.key === "ArrowDown") {
                  e.preventDefault();
                  setAcIndex((i) => (i + 1) % suggestions.length);
                  return;
                }
                if (e.key === "ArrowUp") {
                  e.preventDefault();
                  setAcIndex(
                    (i) => (i - 1 + suggestions.length) % suggestions.length,
                  );
                  return;
                }
                if (e.key === "Tab") {
                  e.preventDefault();
                  insertSuggestion(suggestions[acIndex].name);
                  return;
                }
              }
              if (e.key === "Enter") {
                setShowAc(false);
                if (validation.valid) {
                  onApply(value);
                }
              } else if (e.key === "Escape") {
                setShowAc(false);
              }
            }}
          />

          {suggestions.length > 0 && showAc && (
            <div className="autocomplete-menu" role="listbox">
              {suggestions.map((s, idx) => (
                <div
                  key={s.name}
                  className={`autocomplete-item ${idx === acIndex ? "highlighted" : ""}`}
                  onMouseDown={(e) => {
                    e.preventDefault();
                    insertSuggestion(s.name);
                  }}
                >
                  <span className="ac-name">{s.name}</span>
                  <span className="ac-type">{s.value_type}</span>
                  <span className="ac-desc">{s.description}</span>
                </div>
              ))}
            </div>
          )}
        </div>

        <button
          id="btn-apply-filter"
          className="btn btn-primary"
          onClick={() => onApply(value)}
          disabled={!validation.valid}
        >
          Apply
        </button>

        {appliedFilter && (
          <button
            id="btn-clear-filter"
            className="btn"
            onClick={() => {
              onChange("");
              onApply("");
            }}
          >
            Clear
          </button>
        )}

        <button
          id="btn-export-tslog"
          className="btn"
          onClick={() => api.downloadExport(appliedFilter, "ndjson").catch(() => {})}
          disabled={matchedCount === 0}
          title="Export matching sealed frames as NDJSON (.tslog) with cryptographic envelopes"
        >
          Export .tslog
        </button>

        <button
          id="btn-export-csv"
          className="btn"
          onClick={() => api.downloadExport(appliedFilter, "csv").catch(() => {})}
          disabled={matchedCount === 0}
          title="Export matching frames summary as CSV"
        >
          CSV
        </button>

        <span className="filter-metrics">
          {matchedCount} / {scannedCount} frames ({evalUs} µs)
        </span>
      </div>

      {!validation.valid && validation.error && (
        <div className="filter-error-banner">
          Syntax error{validation.column ? ` at col ${validation.column}` : ""}:{" "}
          {validation.error}
        </div>
      )}

      <div className="filter-presets">
        <span className="preset-label">Presets:</span>
        {PRESETS.map((p) => (
          <button
            key={p.label}
            className={`preset-chip ${appliedFilter === p.expr ? "active" : ""}`}
            onClick={() => {
              onChange(p.expr);
              onApply(p.expr);
            }}
            title={p.expr || "Show all captured frames"}
          >
            {p.label}
          </button>
        ))}
      </div>
    </section>
  );
}
