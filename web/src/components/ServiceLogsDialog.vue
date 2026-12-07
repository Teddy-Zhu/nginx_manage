<script setup lang="ts">
import { nextTick, ref, useTemplateRef, watch } from "vue";
import { NButton, NEmpty, NModal, NSpin } from "naive-ui";
import { apiError, useNodeAPI } from "../api/client";
import { liveDisconnected } from "../api/live";
import { copyText } from "../utils/copy";
import { useFeedback } from "../composables/feedback";

const show = defineModel<boolean>("show", { required: true });
const props = defineProps<{ app: "frps" | "fail2ban"; name: string }>();
const api = useNodeAPI();
const { notifyError, notifySuccess } = useFeedback();
const log = ref("");
const hasError = ref(false);
const loading = ref(false);
const paused = ref(false);
const output = useTemplateRef("output");

watch([show, () => props.app], () => {
  log.value = "";
  hasError.value = false;
  paused.value = false;
});
watch([show, () => props.app, paused], ([visible, app, freeze], _, cleanup) => {
  loading.value = visible && !freeze && !log.value;
  if (!visible || freeze) return;
  let subscribed = true;
  try {
    const stop = api.watchServiceLogs(
      app,
      (text) => {
        const box = output.value;
        const follow =
          !box || box.scrollHeight - box.scrollTop - box.clientHeight < 24;
        log.value = text;
        hasError.value = false;
        loading.value = false;
        if (follow) {
          void nextTick(() => {
            if (subscribed && output.value)
              output.value.scrollTop = output.value.scrollHeight;
          });
        }
      },
      (failure) => {
        if (failure.code !== "CANCELLED") {
          hasError.value = true;
          notifyError(failure, { key: `service-logs:${props.app}` });
        }
        loading.value = false;
      },
    );
    cleanup(() => {
      subscribed = false;
      stop();
    });
  } catch (failure) {
    const err = apiError(failure);
    hasError.value = true;
    notifyError(err, { key: `service-logs:${props.app}` });
    loading.value = false;
  }
});
async function copy() {
  try {
    await copyText(log.value);
    notifySuccess("日志已复制");
  } catch {
    notifyError("无法复制日志");
  }
}
</script>

<template>
  <NModal
    v-model:show="show"
    preset="card"
    :title="name + ' · 服务日志'"
    :style="{ width: '900px', maxWidth: 'calc(100vw - 32px)' }"
  >
    <div class="page-stack">
      <p v-if="liveDisconnected && !paused" class="status-note is-warning">
        实时日志流已断开，正在尝试重新连接…
      </p>
      <NSpin v-if="!hasError || log" :show="loading && !liveDisconnected">
        <pre v-if="log" ref="output" class="service-log">{{ log }}</pre>
        <NEmpty v-else :description="loading ? '正在读取日志' : '暂无日志'" />
      </NSpin>
      <NEmpty v-else description="暂时无法读取服务日志" />
    </div>
    <template #footer>
      <div class="button-row">
        <NButton @click="paused = !paused">
          {{ paused ? "继续更新" : "暂停更新" }}
        </NButton>
        <NButton :disabled="!log" @click="copy">
          复制日志
        </NButton>
      </div>
    </template>
  </NModal>
</template>

<style scoped>
.service-log {
  max-height: 60vh;
  overflow: auto;
  white-space: pre-wrap;
  overflow-wrap: anywhere;
  margin: 0;
  padding: 14px;
  border-radius: var(--radius-md);
  background: var(--surface-soft);
  border: 1px solid var(--border-subtle);
  font-family: var(--font-mono);
  font-size: 12px;
  line-height: 1.7;
}
</style>
