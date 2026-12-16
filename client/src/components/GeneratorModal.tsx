import React, { useEffect, useState } from "react";
import { X, RefreshCw, Copy, Check } from "lucide-react";
import { generatePassphrase, generatePassword } from "../api/tauri";

interface Props {
  onClose: () => void;
}

export const GeneratorModal: React.FC<Props> = ({ onClose }) => {
  const [mode, setMode] = useState<"password" | "passphrase">("password");

  // Password options
  const [useRange, setUseRange] = useState(false);
  const [minLength, setMinLength] = useState(16);
  const [maxLength, setMaxLength] = useState(24);
  const [lowercase, setLowercase] = useState(true);
  const [uppercase, setUppercase] = useState(true);
  const [digits, setDigits] = useState(true);
  const [symbols, setSymbols] = useState(true);
  const [excludeAmbiguous, setExcludeAmbiguous] = useState(false);

  // Passphrase options
  const [wordCount, setWordCount] = useState(5);
  const [separator, setSeparator] = useState("-");
  const [capitalize, setCapitalize] = useState(true);
  const [includeNumber, setIncludeNumber] = useState(true);

  const [value, setValue] = useState("");
  const [entropy, setEntropy] = useState(0);
  const [copied, setCopied] = useState(false);

  const generate = async () => {
    if (mode === "password") {
      const res = await generatePassword({
        length: maxLength,
        min_length: useRange ? minLength : null,
        max_length: useRange ? maxLength : null,
        lowercase,
        uppercase,
        digits,
        symbols,
        exclude_ambiguous: excludeAmbiguous,
      });
      setValue(res.value);
      setEntropy(res.entropy_bits);
    } else {
      const res = await generatePassphrase({
        word_count: wordCount,
        separator: separator || "-",
        capitalize,
        include_number: includeNumber,
      });
      setValue(res.value);
      setEntropy(res.entropy_bits);
    }
  };

  useEffect(() => {
    generate();
  }, [
    mode,
    useRange,
    minLength,
    maxLength,
    lowercase,
    uppercase,
    digits,
    symbols,
    excludeAmbiguous,
    wordCount,
    separator,
    capitalize,
    includeNumber,
  ]);

  return (
    <div className="modal-backdrop">
      <div className="modal-card">
        <div className="modal-header">
          <h3 style={{ fontSize: 16, fontWeight: 700 }}>Password &amp; Passphrase Generator</h3>
          <button onClick={onClose}>
            <X size={18} />
          </button>
        </div>

        <div className="auth-tabs">
          <button
            className={`auth-tab ${mode === "password" ? "active" : ""}`}
            onClick={() => setMode("password")}
          >
            Random Password
          </button>
          <button
            className={`auth-tab ${mode === "passphrase" ? "active" : ""}`}
            onClick={() => setMode("passphrase")}
          >
            Passphrase
          </button>
        </div>

        <div className="field-card">
          <div className="mono" style={{ fontSize: 15, wordBreak: "break-all", marginBottom: 10 }}>
            {value}
          </div>
          <div className="field-row">
            <span style={{ fontSize: 12, color: "var(--success)" }}>
              {value.length} chars · {entropy} bits entropy
            </span>
            <div style={{ display: "flex", gap: 6 }}>
              <button className="btn btn-secondary btn-sm" onClick={generate}>
                <RefreshCw size={13} /> Regenerate
              </button>
              <button
                className="btn btn-primary btn-sm"
                onClick={async () => {
                  await navigator.clipboard.writeText(value);
                  setCopied(true);
                  setTimeout(() => setCopied(false), 1400);
                }}
              >
                {copied ? <Check size={13} /> : <Copy size={13} />} {copied ? "Copied" : "Copy"}
              </button>
            </div>
          </div>
        </div>

        {mode === "password" ? (
          <div style={{ display: "grid", gap: 10 }}>
            <label style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 13 }}>
              <input
                type="checkbox"
                checked={useRange}
                onChange={(e) => setUseRange(e.target.checked)}
                style={{ width: "auto" }}
              />
              Random length between X and Y
            </label>

            <div style={{ display: "flex", gap: 10 }}>
              {useRange && (
                <div className="form-group" style={{ flex: 1, marginBottom: 0 }}>
                  <label className="form-label">Min Length: {minLength}</label>
                  <input
                    type="range"
                    min={8}
                    max={maxLength}
                    value={minLength}
                    onChange={(e) => setMinLength(Number(e.target.value))}
                  />
                </div>
              )}
              <div className="form-group" style={{ flex: 1, marginBottom: 0 }}>
                <label className="form-label">
                  {useRange ? `Max Length: ${maxLength}` : `Length: ${maxLength}`}
                </label>
                <input
                  type="range"
                  min={useRange ? minLength : 8}
                  max={64}
                  value={maxLength}
                  onChange={(e) => setMaxLength(Number(e.target.value))}
                />
              </div>
            </div>

            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 8, marginTop: 4 }}>
              <label style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 13 }}>
                <input
                  type="checkbox"
                  checked={uppercase}
                  onChange={(e) => setUppercase(e.target.checked)}
                  style={{ width: "auto" }}
                />
                Uppercase (A-Z)
              </label>
              <label style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 13 }}>
                <input
                  type="checkbox"
                  checked={lowercase}
                  onChange={(e) => setLowercase(e.target.checked)}
                  style={{ width: "auto" }}
                />
                Lowercase (a-z)
              </label>
              <label style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 13 }}>
                <input
                  type="checkbox"
                  checked={digits}
                  onChange={(e) => setDigits(e.target.checked)}
                  style={{ width: "auto" }}
                />
                Numbers (0-9)
              </label>
              <label style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 13 }}>
                <input
                  type="checkbox"
                  checked={symbols}
                  onChange={(e) => setSymbols(e.target.checked)}
                  style={{ width: "auto" }}
                />
                Special Chars (!@#$...)
              </label>
            </div>

            <label style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 13 }}>
              <input
                type="checkbox"
                checked={excludeAmbiguous}
                onChange={(e) => setExcludeAmbiguous(e.target.checked)}
                style={{ width: "auto" }}
              />
              Exclude ambiguous characters (0, O, 1, l, I)
            </label>
          </div>
        ) : (
          <div style={{ display: "grid", gap: 10 }}>
            <div className="form-group" style={{ marginBottom: 0 }}>
              <label className="form-label">Words: {wordCount}</label>
              <input
                type="range"
                min={3}
                max={12}
                value={wordCount}
                onChange={(e) => setWordCount(Number(e.target.value))}
              />
            </div>
            <div className="form-group" style={{ marginBottom: 0 }}>
              <label className="form-label">Word Separator</label>
              <select value={separator} onChange={(e) => setSeparator(e.target.value)}>
                <option value="-">Hyphen (-)</option>
                <option value="_">Underscore (_)</option>
                <option value=".">Period (.)</option>
                <option value=" ">Space</option>
              </select>
            </div>
            <label style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 13 }}>
              <input
                type="checkbox"
                checked={capitalize}
                onChange={(e) => setCapitalize(e.target.checked)}
                style={{ width: "auto" }}
              />
              Capitalize each word
            </label>
            <label style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 13 }}>
              <input
                type="checkbox"
                checked={includeNumber}
                onChange={(e) => setIncludeNumber(e.target.checked)}
                style={{ width: "auto" }}
              />
              Include a random number
            </label>
          </div>
        )}
      </div>
    </div>
  );
};
