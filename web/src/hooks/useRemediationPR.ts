import { useEffect, useState } from 'react';
import { api } from '../lib';
import type { BotStatusResponse, RemediationPRRequest, RemediationPRResponse } from '../lib';

function isBotStatusResponse(res: unknown): res is BotStatusResponse {
  return Boolean(res && typeof res === 'object' && 'pr_bot_enabled' in res);
}

export function useBotStatus(enabled = true): BotStatusResponse | null {
  const [botStatus, setBotStatus] = useState<BotStatusResponse | null>(null);

  useEffect(() => {
    if (!enabled) return;
    let cancelled = false;
    api
      .getBotStatus()
      .then((res) => {
        if (!cancelled && isBotStatusResponse(res)) {
          setBotStatus(res);
        }
      })
      .catch(() => {
        if (!cancelled) setBotStatus(null);
      });
    return () => {
      cancelled = true;
    };
  }, [enabled]);

  return botStatus;
}

export function useRemediationPR(fetchBotStatus = true) {
  const botStatus = useBotStatus(fetchBotStatus);
  const [prModalOpen, setPrModalOpen] = useState(false);
  const [prLoading, setPrLoading] = useState(false);
  const [prError, setPrError] = useState('');
  const [prResult, setPrResult] = useState<RemediationPRResponse | null>(null);
  const [prLastReq, setPrLastReq] = useState<RemediationPRRequest | null>(null);

  const runRemediationPR = async (req: RemediationPRRequest) => {
    setPrLastReq(req);
    setPrModalOpen(true);
    setPrLoading(true);
    setPrError('');
    setPrResult(null);
    try {
      const res = await api.createRemediationPR(req);
      setPrResult(res);
    } catch (e) {
      setPrError(String(e));
    } finally {
      setPrLoading(false);
    }
  };

  return {
    botStatus,
    prModalOpen,
    prLoading,
    prError,
    prResult,
    prLastReq,
    closePrModal: () => setPrModalOpen(false),
    runRemediationPR,
  };
}
