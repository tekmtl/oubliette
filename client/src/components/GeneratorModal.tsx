import React, { useEffect, useState } from "react";
import { X, RefreshCw, Copy, Check } from "lucide-react";
import { generatePassphrase, generatePassword } from "../api/tauri";

interface Props {
  onClose: () => void;
}

export const GeneratorModal: React.FC<Props> = ({ onClose }) => {
  const [mode, setMode] = useState<"password" | "passphrase">("password");
  const [length, setLength] = useState(20);
  const [wordCount, setWordCount] = useState(5);
  const [symbols, setSymbols] = useState(true);
  const [digits, setDigits] = useState(true);
  const [value, setValue] = useState("");
  const [entropy, setEntropy] = useState(0);
  const [copied, setCopied] = useState(false);

  const generate = async () => {
    if (mode === "password") {
      const res = await generatePassword({
        length,
        lowercase: true,
        uppercase: true,
        digits,
        symbols,
        exclude_ambiguous: false,
      });
      setValue(res.value);
      setEntropy(res.entropy_bits);
    } else {
      const res = await generatePassphrase({
        word_count: wordCount,
        separator: "-",
        capitalize: true,
        include_number: true,
      });
      setValue(res.value);
      setEntropy(res.entropy_bits);
    }
  };

  useEffect(() => {
    generate();
  }, [mode, length, wordCount, symbols, digits]);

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
            <span style={{ fontSize: 12, color: "var(--success)" }}>{entropy} bits entropy</span>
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
            <div className="form-group">
              <label className="form-label">Length: {length}</label>
              <input
                type="range"
                min={8}
                max={64}
                value={length}
                onChange={(e) => setLength(Number(e.target.value))}
              />
            </div>
            <label style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 13 }}>
              <input
                type="checkbox"
                checked={digits}
                onChange={(e) => setDigits(e.target.checked)}
                style={{ width: "auto" }}
              />
              Include Numbers (0-9)
            </label>
            <label style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 13 }}>
              <input
                type="checkbox"
                checked={symbols}
                onChange={(e) => setSymbols(e.target.checked)}
                style={{ width: "auto" }}
              />
              Include Symbols (!@#$...)
            </label>
          </div>
        ) : (
          <div className="form-group">
            <label className="form-label">Words: {wordCount}</label>
            <input
              type="range"
              min={3}
              max={10}
              value={wordCount}
              onChange={(e) => setWordCount(Number(e.target.value))}
            />
          </div>
        )}
      </div>
    </div>
  );
};
