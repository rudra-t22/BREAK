"use client";

import { createContext, useState, type ReactNode } from "react";

type Toast = { id: string; message: string };

export const ToastContext = createContext<(message: string) => void>(() => {});

export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<Toast[]>([]);

  function show(message: string) {
    const id = Math.random().toString(36).slice(2);
    setToasts((current) => [...current, { id, message }]);
    setTimeout(() => setToasts((current) => current.filter((t) => t.id !== id)), 4000);
  }

  return (
    <ToastContext.Provider value={show}>
      {children}
      <ul>
        {toasts.map((toast) => (
          <li key={toast.id}>{toast.message}</li>
        ))}
      </ul>
    </ToastContext.Provider>
  );
}
