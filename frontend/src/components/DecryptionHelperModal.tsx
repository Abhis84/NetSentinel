import React, { useEffect, useRef, useState } from 'react';
import { Copy, EyeOff, KeyRound, Lock, ShieldCheck, Unlock, Upload, X } from 'lucide-react';

/** Redact sensitive Authorization headers, Cookies, Bearer tokens, and API keys when enabled. */
export function maskSensitiveText(text: string, enabled: boolean): string {
  if (!enabled || !text) return text;
  return text
    .replace(/((?:Authorization|Proxy-Authorization)\s*:\s*)[^\r\n]+/gi, '$1[MASKED]')
    .replace(/((?:Cookie|Set-Cookie)\s*:\s*)[^\r\n]+/gi, '$1[MASKED]')
    .replace(/(Bearer\s+)[A-Za-z0-9\-._~+/]+=*/gi, '$1[MASKED]')
    .replace(/((?:api[_-]?key|token|sessionid|password|secret)\s*=\s*)[^&\s\r\n"']+/gi, '$1[MASKED]');
}

interface Props {
  open: boolean;
  onClose: () => void;
  sessionId: number | null;
  maskSensitive: boolean;
  onToggleMask: () => void;
}

const BROWSER_SNIPPETS = [
  {
    label: 'Linux / macOS — Chrome (isolated lab profile)',
    cmd: 'SSLKEYLOGFILE="$PWD/lab_sslkey.log" google-chrome --user-data-dir=/tmp/ns_lab_chrome --new-window',
  },
  {
    label: 'Linux / macOS — Firefox (isolated lab profile)',
    cmd: 'SSLKEYLOGFILE="$PWD/lab_sslkey.log" firefox -profile /tmp/ns_lab_ff -no-remote',
  },
  {
    label: 'Windows PowerShell — Chrome (isolated lab profile)',
    cmd: '$env:SSLKEYLOGFILE="$PWD\\lab_sslkey.log"; Start-Process chrome "--user-data-dir=$env:TEMP\\ns_lab_chrome"',
  },
];

export const DecryptionHelperModal: React.FC<Props> = ({
  open,
  onClose,
  sessionId,
  maskSensitive,
  onToggleMask,
}) => {
  const [keys, setKeys] = useState<Array<{ id: number; protocol: string; name: string; key_type: string; enabled: boolean }>>([]);
  const [dragActive, setDragActive] = useState(false);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [copiedIdx, setCopiedIdx] = useState<number | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);

  const loadKeys = async () => {
    try {
      const res = await fetch('/api/suite/decryption-keys');
      if (res.ok) {
        const data = await res.json();
        setKeys(data.items || []);
      }
    } catch {
      // ignore
    }
  };

  useEffect(() => {
    if (open) loadKeys();
  }, [open]);

  if (!open) return null;

  const hasTlsKey = keys.some((k) => k.enabled && k.protocol.toLowerCase() === 'tls');

  const uploadKeyFile = async (file: File) => {
    setStatusMsg(null);
    const fd = new FormData();
    fd.append('protocol', 'tls');
    fd.append('name', sessionId ? `Session #${sessionId} Keylog (${file.name})` : file.name);
    fd.append('key_type', 'keylog_file');
    if (sessionId) fd.append('session_id', String(sessionId));
    fd.append('auto_clear_on_session_end', 'true');
    fd.append('file', file);
    try {
      const res = await fetch('/api/suite/keys', { method: 'POST', body: fd });
      if (!res.ok) throw new Error(`Upload failed (${res.status})`);
      const data = await res.json();
      setStatusMsg(`Bound keylog "${data.name}" safely in data/keys/ (0600 perms).`);
      await loadKeys();
    } catch (e) {
      setStatusMsg(e instanceof Error ? e.message : 'Upload failed');
    }
  };

  const copySnippet = async (idx: number, cmd: string) => {
    try {
      await navigator.clipboard.writeText(cmd);
      setCopiedIdx(idx);
      window.setTimeout(() => setCopiedIdx(null), 1600);
    } catch {
      // ignore
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 p-4 backdrop-blur-sm">
      <div className="flex max-h-[88vh] w-full max-w-2xl flex-col rounded-2xl border border-slate-700 bg-[#0b101d] shadow-2xl">
        <div className="flex items-start justify-between border-b border-slate-800 px-6 py-4">
          <div className="flex items-center gap-2.5">
            <div className="rounded-xl border border-violet-500/40 bg-violet-500/15 p-2 text-violet-300">
              <KeyRound className="h-5 w-5" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h2 className="text-base font-semibold text-slate-100">Lab Decryption Helper</h2>
                <span
                  className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[10px] font-semibold ${
                    hasTlsKey
                      ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
                      : 'border-amber-500/40 bg-amber-500/15 text-amber-200'
                  }`}
                >
                  {hasTlsKey ? <Unlock className="h-3 w-3" /> : <Lock className="h-3 w-3" />}
                  {hasTlsKey ? 'Decrypted Ready' : 'Key Missing'}
                </span>
              </div>
              <p className="text-xs text-slate-400">
                Safely decrypt your own lab HTTPS/TLS traffic using a dedicated browser profile
              </p>
            </div>
          </div>
          <button onClick={onClose} className="rounded border border-slate-800 p-1 text-slate-400 hover:text-white">
            <X className="h-4 w-4" />
          </button>
        </div>

        <div data-lenis-prevent className="flex-1 space-y-4 overflow-y-auto px-6 py-4 text-xs">
          {/* Default-ON Mask Auth & Cookies Toggle */}
          <div className="flex items-center justify-between gap-3 rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-3">
            <div className="flex items-center gap-2">
              <EyeOff className="h-4 w-4 text-emerald-300" />
              <div>
                <div className="font-semibold text-emerald-100">Mask Auth & Cookies (Default ON)</div>
                <div className="text-[11px] text-emerald-200/80">
                  Automatically redacts <code className="font-mono">Authorization</code>, <code className="font-mono">Cookie</code>, <code className="font-mono">Set-Cookie</code>, and Bearer tokens in stream text readers.
                </div>
              </div>
            </div>
            <button
              onClick={onToggleMask}
              className={`shrink-0 rounded-lg border px-3 py-1.5 font-semibold transition ${
                maskSensitive
                  ? 'border-emerald-400 bg-emerald-500 text-slate-950'
                  : 'border-slate-700 bg-slate-900 text-slate-300'
              }`}
            >
              {maskSensitive ? 'ON' : 'OFF'}
            </button>
          </div>

          {/* Drag & Drop Keylog */}
          <div>
            <h3 className="mb-1.5 font-semibold text-slate-200">
              1. Drop an <code className="font-mono">SSLKEYLOGFILE</code> {sessionId ? `for Session #${sessionId}` : ''}
            </h3>
            <div
              onDragOver={(e) => { e.preventDefault(); setDragActive(true); }}
              onDragLeave={() => setDragActive(false)}
              onDrop={(e) => {
                e.preventDefault();
                setDragActive(false);
                const f = e.dataTransfer.files?.[0];
                if (f) uploadKeyFile(f);
              }}
              onClick={() => fileRef.current?.click()}
              className={`flex cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed px-4 py-6 text-center transition ${
                dragActive ? 'border-violet-400 bg-violet-500/15' : 'border-slate-700 bg-slate-950/60 hover:border-slate-500'
              }`}
            >
              <input
                ref={fileRef}
                type="file"
                accept=".log,.txt,.key,.pem"
                className="hidden"
                onChange={(e) => {
                  const f = e.target.files?.[0];
                  if (f) uploadKeyFile(f);
                  e.target.value = '';
                }}
              />
              <Upload className="h-5 w-5 text-violet-300" />
              <p className="mt-2 font-medium text-slate-200">Drag & drop lab_sslkey.log here, or click to browse</p>
              <p className="mt-0.5 text-[11px] text-slate-500">Stored strictly locally in data/keys/ (0600 permissions) and never uploaded externally</p>
            </div>
            {statusMsg && (
              <div className="mt-2 rounded-lg border border-cyan-500/30 bg-cyan-500/10 px-3 py-1.5 text-[11px] text-cyan-100">
                {statusMsg}
              </div>
            )}
          </div>

          {/* Dedicated Browser Profile Instructions */}
          <div>
            <h3 className="mb-1.5 font-semibold text-slate-200">2. Launch a Dedicated Lab Browser Profile (keeps personal browser safe)</h3>
            <div className="space-y-2">
              {BROWSER_SNIPPETS.map((s, idx) => (
                <div key={s.label} className="rounded-lg border border-slate-800 bg-slate-950/70 p-2.5">
                  <div className="mb-1 flex items-center justify-between text-[11px] text-slate-400">
                    <span>{s.label}</span>
                    <button onClick={() => copySnippet(idx, s.cmd)} className="inline-flex items-center gap-1 text-cyan-300 hover:text-cyan-200">
                      <Copy className="h-3 w-3" /> {copiedIdx === idx ? 'Copied!' : 'Copy'}
                    </button>
                  </div>
                  <code className="block break-all font-mono text-[10px] text-slate-200">{s.cmd}</code>
                </div>
              ))}
            </div>
          </div>

          {/* Active Keys */}
          <div>
            <h3 className="mb-1.5 flex items-center gap-1.5 font-semibold text-slate-200">
              <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" /> Bound Keys ({keys.length})
            </h3>
            {keys.length === 0 ? (
              <div className="rounded-lg border border-slate-800 bg-slate-950/50 p-3 text-center text-slate-500">
                No keys bound yet — encrypted HTTPS/TLS streams will appear as ciphertext.
              </div>
            ) : (
              <div className="space-y-1.5">
                {keys.map((k) => (
                  <div key={k.id} className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-1.5 font-mono text-[11px]">
                    <span className="text-slate-200">
                      <span className="mr-1.5 rounded bg-violet-500/20 px-1 py-0.5 text-[10px] uppercase text-violet-300">{k.protocol}</span>
                      {k.name}
                    </span>
                    <span className="text-emerald-400">Active</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
