import { useEffect, useRef, useState } from 'react';
import type { WSEvent } from '../types/api';

export function useLiveSocket(onEvent: (event: WSEvent) => void) {
  const [connected, setConnected] = useState(false);
  const onEventRef = useRef(onEvent);
  onEventRef.current = onEvent;

  useEffect(() => {
    let active = true;
    let ws: WebSocket | null = null;
    let retryTimer: number | null = null;
    let retryDelay = 1000;

    const connect = () => {
      if (!active) return;
      const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      const url = `${proto}//${window.location.host}/ws/live`;
      ws = new WebSocket(url);

      ws.onopen = () => {
        if (!active) return;
        setConnected(true);
        retryDelay = 1000;
      };

      ws.onmessage = (evt) => {
        try {
          const parsed = JSON.parse(evt.data) as WSEvent;
          onEventRef.current(parsed);
        } catch {
          // Ignore malformed payloads
        }
      };

      ws.onclose = () => {
        if (!active) return;
        setConnected(false);
        retryTimer = window.setTimeout(connect, retryDelay);
        retryDelay = Math.min(retryDelay * 1.6, 8000);
      };

      ws.onerror = () => {
        ws?.close();
      };
    };

    connect();

    return () => {
      active = false;
      if (retryTimer !== null) window.clearTimeout(retryTimer);
      ws?.close();
    };
  }, []);

  return { connected };
}
