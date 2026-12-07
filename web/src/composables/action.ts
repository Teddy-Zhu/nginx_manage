import { randomUUID } from "../utils/crypto";
import { ref } from "vue";
import { useFeedback } from "./feedback";

export function useAction() {
  const busy = ref(false);
  const { message, notifyError, notifySuccess } = useFeedback();
  async function run<T>(
    action: () => Promise<T>,
    success?: string,
  ): Promise<T | undefined> {
    if (busy.value) return;
    busy.value = true;
    try {
      const result = await action();
      if (success) notifySuccess(success);
      return result;
    } catch (error) {
      notifyError(error);
    } finally {
      busy.value = false;
    }
  }
  return { busy, run, message };
}

export function useIdempotency() {
  let previous = "",
    key = "";
  return (payload: unknown) => {
    const digest = JSON.stringify(payload);
    if (digest !== previous || !key) {
      previous = digest;
      key = randomUUID();
    }
    return key;
  };
}
