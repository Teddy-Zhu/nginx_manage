<script setup lang="ts">
import { useLiveRefresh } from "../composables/live";
import { h, onMounted, onUnmounted, ref, watch } from "vue";
import { NButton, useDialog, useNotification } from "naive-ui";
import { api } from "../api/client";
import { loadedFrontendEntries } from "../frontend-version";

const changed = ref(false);
const controller = new AbortController();
const reading = ref(false);
let closed = false;
let notified = false;
const notification = useNotification();
const dialog = useDialog();

async function check() {
  if (closed || reading.value || document.hidden) return;
  reading.value = true;
  try {
    const version = await api.systemVersion(controller.signal);
    if (closed) return;
    if (version.frontend_id && loadedFrontendEntries.length) {
      changed.value =
        JSON.stringify([...version.frontend_entries].sort()) !==
        JSON.stringify(loadedFrontendEntries);
    }
  } catch {
    // 后台版本探测失败不展示内嵌或弹窗告警，避免干扰当前操作
  } finally {
    reading.value = false;
  }
}

function confirmReload() {
  dialog.warning({
    title: "重新载入页面",
    content: "重新载入会丢弃尚未保存的表单修改，是否继续？",
    positiveText: "立即重载",
    negativeText: "稍后再说",
    onPositiveClick: () => window.location.reload(),
  });
}

watch(changed, (hasUpdate) => {
  if (!hasUpdate || notified) return;
  notified = true;
  notification.info({
    title: "发现面板新版本",
    content: "保存当前修改后可重新载入页面以应用更新。",
    duration: 0,
    action: () =>
      h(
        NButton,
        {
          size: "small",
          type: "primary",
          secondary: true,
          onClick: confirmReload,
        },
        { default: () => "重新载入" },
      ),
  });
});

onMounted(() => void check());
onUnmounted(() => {
  closed = true;
  controller.abort();
});
useLiveRefresh(api, ["version"], check, () => reading.value);
</script>

<template>
  <span v-if="false" />
</template>
