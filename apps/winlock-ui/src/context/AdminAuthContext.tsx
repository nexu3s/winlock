import React, {
  createContext,
  useCallback,
  useContext,
  useRef,
  useState,
} from "react";
import { isAdminAuthError, tauriApi } from "../api/tauri";
import { AuthPromptModal } from "../components/AuthPromptModal";
import { usePreferences } from "../i18n";
import type { AuthProof, SecurityConfigSnapshot } from "../types/ipc";

export class AuthCancelledError extends Error {
  constructor() {
    super("Authentication cancelled");
    this.name = "AuthCancelledError";
  }
}

interface AdminAuthContextValue {
  adminToken: string | null;
  setAdminToken: (token: string | null) => void;
  clearAdminToken: () => void;
  withAdminAuth: <T>(fn: (auth: AuthProof) => Promise<T>) => Promise<T>;
  promptForAuth: (options?: {
    title?: string;
    description?: string;
  }) => Promise<AuthProof>;
}

const AdminAuthContext = createContext<AdminAuthContextValue | null>(null);

interface PendingPrompt {
  title: string;
  description: string;
  resolve: (proof: AuthProof) => void;
  reject: (err: unknown) => void;
}

export const AdminAuthProvider: React.FC<{
  helloAvailable: boolean;
  children: React.ReactNode;
}> = ({ helloAvailable, children }) => {
  const { t } = usePreferences();
  const [adminToken, setAdminTokenState] = useState<string | null>(null);
  const tokenRef = useRef<string | null>(null);
  const [secConfig, setSecConfig] = useState<SecurityConfigSnapshot | null>(
    null
  );
  const [pendingPrompt, setPendingPrompt] = useState<PendingPrompt | null>(
    null
  );
  const inflightPromptPromise = useRef<Promise<AuthProof> | null>(null);

  const setAdminToken = useCallback((token: string | null) => {
    tokenRef.current = token;
    setAdminTokenState(token);
  }, []);

  const clearAdminToken = useCallback(() => {
    tokenRef.current = null;
    setAdminTokenState(null);
    setPendingPrompt((cur) => {
      if (cur) {
        cur.reject(new AuthCancelledError());
      }
      return null;
    });
    void tauriApi.clearCachedAdminToken().catch(() => {});
  }, []);

  const promptForAuth = useCallback(
    (options?: { title?: string; description?: string }): Promise<AuthProof> => {
      if (inflightPromptPromise.current) {
        return inflightPromptPromise.current;
      }

      const promise = (async () => {
        const cfg = await tauriApi.getSecurityConfig().catch(() => null);
        setSecConfig(cfg);
        return await new Promise<AuthProof>((resolve, reject) => {
          setPendingPrompt({
            title: options?.title ?? t.dashboard.controlAuthTitle,
            description: options?.description ?? t.dashboard.controlAuthDesc,
            resolve,
            reject,
          });
        });
      })().finally(() => {
        inflightPromptPromise.current = null;
      });

      inflightPromptPromise.current = promise;
      return promise;
    },
    [t.dashboard.controlAuthDesc, t.dashboard.controlAuthTitle]
  );

  const withAdminAuth = useCallback(
    async <T,>(fn: (auth: AuthProof) => Promise<T>): Promise<T> => {
      let token = tokenRef.current;
      if (!token) {
        token = await tauriApi.getCachedAdminToken().catch(() => null);
        if (token) setAdminToken(token);
      }

      if (token) {
        try {
          return await fn({ proof_kind: "admin_token", token });
        } catch (err) {
          if (!isAdminAuthError(err)) {
            throw err;
          }
          clearAdminToken();
        }
      }

      const proof = await promptForAuth();
      if (proof.proof_kind === "admin_token") {
        setAdminToken(proof.token);
      }
      return await fn(proof);
    },
    [clearAdminToken, promptForAuth, setAdminToken]
  );

  return (
    <AdminAuthContext.Provider
      value={{
        adminToken,
        setAdminToken,
        clearAdminToken,
        withAdminAuth,
        promptForAuth,
      }}
    >
      {children}
      <AuthPromptModal
        open={pendingPrompt !== null}
        title={pendingPrompt?.title ?? t.dashboard.controlAuthTitle}
        description={
          pendingPrompt?.description ?? t.dashboard.controlAuthDesc
        }
        securityConfig={secConfig}
        helloAvailable={helloAvailable}
        onCancel={() => {
          const p = pendingPrompt;
          setPendingPrompt(null);
          p?.reject(new AuthCancelledError());
        }}
        onAuthenticated={(proof) => {
          if (proof.proof_kind === "admin_token") {
            setAdminToken(proof.token);
          }
          const p = pendingPrompt;
          setPendingPrompt(null);
          p?.resolve(proof);
        }}
      />
    </AdminAuthContext.Provider>
  );
};

export function useAdminAuth(): AdminAuthContextValue {
  const ctx = useContext(AdminAuthContext);
  if (!ctx) {
    throw new Error("useAdminAuth must be used within AdminAuthProvider");
  }
  return ctx;
}
