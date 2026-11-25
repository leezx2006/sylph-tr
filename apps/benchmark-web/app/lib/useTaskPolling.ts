"use client";

import {useCallback, useEffect, useRef, useState} from "react";
import {SylphApi, isWorkflowActive} from "./api";

/** GET-only lifecycle: restoring or cancelling a task must not create another run. */
export function useTaskPolling<T extends {state: string}>({api, id, state, load, onUpdate, onError, timeoutMs = 900_000}: {
  api: SylphApi; id?: string; state?: string;
  load: (id: string, signal: AbortSignal) => Promise<T>;
  onUpdate: (value: T) => void; onError: (message: string) => void; timeoutMs?: number;
}) {
  const callbacks = useRef({load, onUpdate, onError});
  const [refresh, setRefresh] = useState(0);
  const consumed = useRef(0);
  const active = isWorkflowActive(state);
  useEffect(() => { callbacks.current = {load, onUpdate, onError}; }, [load, onUpdate, onError]);
  useEffect(() => {
    const requested = refresh !== consumed.current;
    consumed.current = refresh;
    if (!id || !active && !requested) return;
    const controller = new AbortController();
    const loader = callbacks.current.load;
    void api.poll(() => loader(id, controller.signal), {
      signal: controller.signal, timeoutMs,
      onUpdate: value => callbacks.current.onUpdate(value),
    }).catch(error => {
      if (!controller.signal.aborted) callbacks.current.onError(error instanceof Error ? error.message : "无法刷新任务进度，请手动重试。");
    });
    return () => controller.abort();
  }, [api, id, active, refresh, timeoutMs]);
  return useCallback(() => setRefresh(value => value + 1), []);
}
