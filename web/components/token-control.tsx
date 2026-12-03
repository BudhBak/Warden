"use client";

import { useCallback, useEffect, useState } from "react";
import { AUTH_EVENT, api, getToken, setToken } from "@/lib/api";
import { escapeControl } from "@/lib/util";
import { Glyph } from "./primitives";

export function TokenControl() {
  const [open, setOpen] = useState(false);
  const [has, setHas] = useState(false);
  const [name, setName] = useState<string | null>(null);
  const [draft, setDraft] = useState("");
  const [bad, setBad] = useState(false);

  const refresh = useCallback(() => {
    const t = getToken();
    setHas(t !== null);
    setBad(false);
    if (!t) {
      setName(null);
      return;
    }
    api
      .me()
      .then((m) => setName(m.name))
      .catch((e: unknown) => {
        setName(null);
        if (e instanceof Error && "status" in e && (e as { status: number }).status === 401) setBad(true);
      });
  }, []);

  useEffect(() => {
    // `#token=wdn_...` link: store it, then strip the fragment so it stays out of history and screenshots.
    // Also on `hashchange`: pasting the link into a tab that already shows the console changes only the hash,
    // which does not remount anything.
    const consume = (): boolean => {
      try {
        const m = /(?:^#|&)token=([^&]+)/.exec(window.location.hash);
        if (!m?.[1]) return false;
        setToken(decodeURIComponent(m[1]));
        const rest = window.location.hash.replace(/(?:^#|&)token=[^&]+/, "").replace(/^&/, "");
        history.replaceState(null, "", window.location.pathname + window.location.search + (rest ? `#${rest}` : ""));
        return true;
      } catch {
        return false; // malformed fragment: ignore
      }
    };
    consume();
    refresh();
    const onHash = () => {
      if (consume()) refresh();
    };
    const on = (e: Event) => {
      const t = (e as CustomEvent<{ type: string }>).detail?.type;
      if (t === "open") setOpen(true);
      else refresh();
    };
    window.addEventListener(AUTH_EVENT, on);
    window.addEventListener("hashchange", onHash);
    return () => {
      window.removeEventListener(AUTH_EVENT, on);
      window.removeEventListener("hashchange", onHash);
    };
  }, [refresh]);

  return (
    <>
      <button type="button" data-testid="token-open" onClick={() => setOpen(true)} className="ml-auto flex items-center gap-1.5 rounded border border-line px-2 py-1 text-xs hover:border-muted">
        <Glyph sev={!has ? "skip" : bad ? "fail" : "pass"} />
        {!has ? "Set API token" : bad ? "Token rejected" : name ? <>token: <span data-testid="token-name">{escapeControl(name)}</span></> : "token set"}
      </button>
      {open ? (
        <div className="fixed inset-0 z-50 flex items-start justify-center bg-black/60 p-4 pt-24" role="presentation" onClick={() => setOpen(false)}>
          <form
            role="dialog"
            aria-label="API token"
            className="w-full max-w-md rounded-lg border border-line bg-panel p-4"
            onClick={(e) => e.stopPropagation()}
            onSubmit={(e) => {
              e.preventDefault();
              if (draft.trim()) setToken(draft.trim());
              setDraft("");
              setOpen(false);
            }}
          >
            <h2 className="font-semibold">API token</h2>
            <p className="mt-1 text-xs text-muted">Needed to start runs. Kept in this browser only (localStorage) and sent as a Bearer header on POST /api/runs. Create one with <code className="font-mono">warden token create --name NAME</code>.</p>
            <input
              type="password"
              data-testid="token-input"
              autoComplete="off"
              spellCheck={false}
              autoFocus
              value={draft}
              onChange={(e) => setDraft(e.target.value)}
              placeholder="wdn_..."
              aria-label="API token"
              className="mt-3 w-full rounded border border-line bg-bg px-2 py-1.5 font-mono text-sm outline-none focus:border-muted"
            />
            <div className="mt-3 flex items-center gap-2">
              <button type="submit" data-testid="token-save" disabled={!draft.trim()} className="rounded border border-fg/40 px-3 py-1 text-sm font-medium hover:bg-fg hover:text-bg disabled:opacity-50">
                Save
              </button>
              {has ? (
                <button type="button" data-testid="token-clear" onClick={() => { setToken(null); setOpen(false); }} className="rounded border border-fail px-3 py-1 text-sm text-fail hover:bg-fail/10">
                  Clear token
                </button>
              ) : null}
              <button type="button" onClick={() => setOpen(false)} className="ml-auto text-sm text-muted hover:text-fg">
                Cancel
              </button>
            </div>
          </form>
        </div>
      ) : null}
    </>
  );
}
