import { useMessage, useNotification } from "naive-ui";
import { ApiError, apiError } from "../api/client";

export interface FeedbackOptions {
  key?: string;
  title?: string;
  dedupeMs?: number;
}

const DEFAULT_DEDUPE_MS = 4000;
const recentMessages = new Map<string, number>();

function shouldEmit(key: string, dedupeMs = DEFAULT_DEDUPE_MS): boolean {
  if (dedupeMs <= 0) return true;
  const now = Date.now();
  const prev = recentMessages.get(key);
  if (prev !== undefined && now - prev < dedupeMs) return false;
  recentMessages.set(key, now);
  if (recentMessages.size > 64) {
    for (const [entryKey, timestamp] of recentMessages) {
      if (now - timestamp >= dedupeMs) recentMessages.delete(entryKey);
    }
  }
  return true;
}

/**
 * 从未知异常中提取可读错误消息；若是请求取消或已由操作弹窗接管的错误，返回空字符串。
 */
export function errorText(cause: unknown, fallback = "操作失败"): string {
  if (typeof cause === "string") return cause.trim();
  if (cause instanceof ApiError) {
    if (cause.code === "CANCELLED" || cause.handledByOperation) return "";
    return cause.message || fallback;
  }
  if (cause instanceof Error) {
    return cause.message || fallback;
  }
  const normalized = apiError(cause);
  if (normalized.code === "CANCELLED" || normalized.handledByOperation) return "";
  return normalized.message || fallback;
}

export function useFeedback() {
  const message = useMessage();
  const notification = useNotification();

  function notifyError(causeOrText: unknown, options?: FeedbackOptions) {
    const text =
      typeof causeOrText === "string"
        ? causeOrText.trim()
        : errorText(causeOrText);
    if (!text) return;
    const dedupeKey = `error:${options?.key ?? text}`;
    if (!shouldEmit(dedupeKey, options?.dedupeMs)) return;
    if (options?.title) {
      notification.error({
        title: options.title,
        content: text,
        duration: 6000,
      });
      return;
    }
    message.error(text, { duration: 5000, closable: true });
  }

  function notifyWarning(text: string, options?: FeedbackOptions) {
    const trimmed = text.trim();
    if (!trimmed) return;
    const dedupeKey = `warning:${options?.key ?? trimmed}`;
    if (!shouldEmit(dedupeKey, options?.dedupeMs)) return;
    if (options?.title) {
      notification.warning({
        title: options.title,
        content: trimmed,
        duration: 5500,
      });
      return;
    }
    message.warning(trimmed, { duration: 4500, closable: true });
  }

  function notifySuccess(text: string, options?: FeedbackOptions) {
    const trimmed = text.trim();
    if (!trimmed) return;
    const dedupeKey = `success:${options?.key ?? trimmed}`;
    if (!shouldEmit(dedupeKey, options?.dedupeMs ?? 1200)) return;
    message.success(trimmed, { duration: 3000 });
  }

  function notifyInfo(text: string, options?: FeedbackOptions) {
    const trimmed = text.trim();
    if (!trimmed) return;
    const dedupeKey = `info:${options?.key ?? trimmed}`;
    if (!shouldEmit(dedupeKey, options?.dedupeMs ?? 1200)) return;
    message.info(trimmed, { duration: 3500 });
  }

  return {
    message,
    notification,
    notifyError,
    notifyWarning,
    notifySuccess,
    notifyInfo,
  };
}
