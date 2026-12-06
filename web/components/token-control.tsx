"use client";

import { useCallback, useEffect, useState } from "react";
import { AUTH_EVENT, api, getToken, setToken } from "@/lib/api";
import { cn, escapeControl } from "@/lib/util";

export function TokenControl() {
  const [open, setOpen] = useState(false);
  const [has, setHas] = useState(false);
  const [name, setName] = useState<string | null>(null);
  const [draft, setDraft] = useState("");
  const [bad, setBad] = useState(false);
  // An open server (WARDEN_AUTH=off, the hosted judge demo) needs no token: show that instead of a "set token" prompt.
  const [open_, setOpenServer] = useState(false);
  useEffect(() => {
    api
      .health()
      .then((h) => setOpenServer(h.auth === "off"))
      .catch(() => setOpenServer(false));
  }, []);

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

  useEffect(() => {
    if (!open) return;
    const k = (e: KeyboardEvent) => e.key === "Escape" && setOpen(false);
    window.addEventListener("keydown", k);
    return () => window.removeEventListener("keydown", k);
  }, [open]);

  const tone = !has ? "bg-faint" : bad ? "bg-fail" : "bg-pass";
  if (open_ && !has && !open)
    return (
      <span
        data-testid="token-open-server"
        title="This server accepts runs without a token. Submissions are rate-limited per client address."
        className="inline-flex h-8 items-center gap-2 rounded-tag border border-line px-2.5 font-mono text-[11px] text-muted"
      >
        <span aria-hidden className="h-1.5 w-1.5 shrink-0 rounded-full bg-pass" />
        no token needed
      </span>
    );
  return (
    <>
      <button
        type="button"
        data-testid="token-open"
        onClick={() => setOpen(true)}
        className={cn("inline-flex h-8 max-w-[11rem] items-center gap-2 rounded-tag border px-2.5 font-mono text-[11px] transition-colors", bad ? "border-fail/50 text-fail" : "border-line text-muted hover:border-line2 hover:text-fg")}
      >
        <span aria-hidden className={cn("h-1.5 w-1.5 shrink-0 rounded-full", tone)} />
        {!has ? (
          "set token"
        ) : bad ? (
          "token rejected"
        ) : name ? (
          <span className="truncate">
            <span className="hidden text-faint sm:inline">token </span>
            <span data-testid="token-name">{escapeControl(name)}</span>
          </span>
        ) : (
          "token set"
        )}
      </button>
      {open ? (
        <div className="fixed inset-0 z-50 flex items-start justify-center bg-black/70 p-4 pt-[12vh]" role="presentation" onClick={() => setOpen(false)}>
          <form
            role="dialog"
            aria-label="API token"
            className="pane w-full max-w-md animate-arrive bg-raised"
            onClick={(e) => e.stopPropagation()}
            onSubmit={(e) => {
              e.preventDefault();
              if (draft.trim()) setToken(draft.trim());
              setDraft("");
              setOpen(false);
            }}
          >
            <div className="border-b border-line px-4 py-3">
              <div className="label">Authorization</div>
              <h2 className="mt-1 font-display text-[17px] font-semibold">API token</h2>
              <p className="mt-1 text-ui text-muted">
                Needed to start runs. Kept in this browser only and sent as a Bearer header on <code className="font-mono text-code text-fg">POST /api/runs</code>. Mint one with{" "}
                <code className="font-mono text-code text-fg">warden token create --name NAME</code>, or open the link <code className="font-mono text-code text-fg">warden up</code> prints.
              </p>
            </div>
            <div className="p-4">
              <input
                type="password"
                data-testid="token-input"
                autoComplete="off"
                spellCheck={false}
                autoFocus
                value={draft}
                onChange={(e) => setDraft(e.target.value)}
                placeholder="wdn_…"
                aria-label="API token"
                className="field h-9"
              />
              <div className="mt-3 flex items-center gap-2">
                <button type="submit" data-testid="token-save" disabled={!draft.trim()} className="btn-primary">
                  Save token
                </button>
                {has ? (
                  <button
                    type="button"
                    data-testid="token-clear"
                    onClick={() => {
                      setToken(null);
                      setOpen(false);
                    }}
                    className="btn border-fail/40 text-fail hover:border-fail"
                  >
                    Clear
                  </button>
                ) : null}
                <button type="button" onClick={() => setOpen(false)} className="btn-ghost ml-auto">
                  Cancel
                </button>
              </div>
            </div>
          </form>
        </div>
      ) : null}
    </>
  );
}
