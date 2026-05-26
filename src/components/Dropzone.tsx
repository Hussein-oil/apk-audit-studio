import { useCallback, useState, useRef } from "react";

interface FileInfo {
  name: string;
  sizeMB: number;
}

const MAX_SIZE_MB = 100;

interface DropzoneProps {
  onFile?: (file: File) => void;
  disabled?: boolean;
}

export function Dropzone({ onFile, disabled = false }: DropzoneProps) {
  const [fileInfo, setFileInfo] = useState<FileInfo | null>(null);
  const [isDragging, setIsDragging] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const inputRef = useRef<HTMLInputElement>(null);

  const processFile = useCallback((file: File) => {
    setError(null);
    if (!file.name.endsWith(".apk")) {
      setError("Only .apk files are accepted.");
      setFileInfo(null);
      return;
    }
    const sizeMB = file.size / (1024 * 1024);
    setFileInfo({ name: file.name, sizeMB });
    onFile?.(file);
  }, [onFile]);

  const onDragOver = useCallback((e: React.DragEvent) => {
    e.preventDefault();
    setIsDragging(true);
  }, []);

  const onDragLeave = useCallback((e: React.DragEvent) => {
    e.preventDefault();
    setIsDragging(false);
  }, []);

  const onDrop = useCallback(
    (e: React.DragEvent) => {
      e.preventDefault();
      setIsDragging(false);
      const file = e.dataTransfer.files[0];
      if (file) processFile(file);
    },
    [processFile]
  );

  const onInputChange = useCallback(
    (e: React.ChangeEvent<HTMLInputElement>) => {
      const file = e.target.files?.[0];
      if (file) processFile(file);
    },
    [processFile]
  );

  return (
    <div
      role="button"
      tabIndex={0}
      aria-label="Drop APK file here or click to browse"
      onClick={() => inputRef.current?.click()}
      onKeyDown={(e) => e.key === "Enter" && inputRef.current?.click()}
      onDragOver={onDragOver}
      onDragLeave={onDragLeave}
      onDrop={onDrop}
      style={{
        border: `2px dashed ${isDragging ? "#4f8ef7" : "#555"}`,
        borderRadius: 12,
        padding: "3rem 2rem",
        textAlign: "center",
        cursor: disabled ? "not-allowed" : "pointer",
        background: isDragging ? "#1a2340" : "#111",
        transition: "background 0.15s, border-color 0.15s",
        userSelect: "none",
        opacity: disabled ? 0.5 : 1,
        pointerEvents: disabled ? "none" : undefined,
      }}
    >
      <input
        ref={inputRef}
        type="file"
        accept=".apk"
        style={{ display: "none" }}
        onChange={onInputChange}
      />

      {!fileInfo && (
        <p style={{ color: "#aaa", margin: 0 }}>
          Drag &amp; drop an <strong>.apk</strong> file here, or click to browse
        </p>
      )}

      {fileInfo && (
        <div>
          <p style={{ margin: "0 0 0.5rem", color: "#e0e0e0", fontWeight: 600 }}>
            {fileInfo.name}
          </p>
          <p style={{ margin: 0, color: "#888", fontSize: "0.9rem" }}>
            {fileInfo.sizeMB.toFixed(2)} MB
          </p>
          {fileInfo.sizeMB > MAX_SIZE_MB && (
            <p
              role="alert"
              style={{
                marginTop: "0.75rem",
                color: "#f5a623",
                fontSize: "0.85rem",
              }}
            >
              Warning: file exceeds {MAX_SIZE_MB} MB — analysis may be slow.
            </p>
          )}
        </div>
      )}

      {error && (
        <p role="alert" style={{ margin: "0.5rem 0 0", color: "#e05252" }}>
          {error}
        </p>
      )}
    </div>
  );
}
