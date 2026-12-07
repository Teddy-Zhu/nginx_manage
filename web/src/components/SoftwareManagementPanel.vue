<script setup lang="ts">
import { NTag } from "naive-ui";
import type { ComponentTask } from "../api/client";
import type {
  RuntimeState,
  SoftwareOperation,
  SoftwareView,
} from "../utils/software";
import SoftwareControls from "./SoftwareControls.vue";
import TaskLogButton from "./TaskLogButton.vue";
defineProps<{
  app: SoftwareView;
  runtime: RuntimeState;
  actions: SoftwareOperation[];
  permitted: boolean;
  logsPermitted: boolean;
  busy: boolean;
  task?: ComponentTask;
  error?: string;
}>();
defineEmits<{ operate: [action: SoftwareOperation] }>();
</script>
<template>
  <div class="page-stack">
    <div class="meta-row">
      <NTag :type="app.status.tone" :bordered="false">
        {{ app.status.label }}
      </NTag>
      <span>{{ app.note }}</span>
    </div>
    <p v-if="error" class="status-note is-warning">
      {{ error }}
    </p>
    <p v-if="task?.error" class="status-note is-error">
      上次操作未完成：{{ task.error }}
    </p>
    <SoftwareControls
      :versioned="app.versioned"
      :installed="app.installed"
      :runtime="runtime"
      :permitted="permitted && (app.installed || app.status.state !== 'unknown')"
      :logs-permitted="logsPermitted"
      :busy="busy"
      :actions="actions"
      @operate="$emit('operate', $event)"
    />
    <div v-if="task" class="management-task">
      <span class="muted">{{
        task.state === "succeeded"
          ? "操作已完成"
          : task.state === "failed"
            ? "操作未完成"
            : "正在处理，请稍候"
      }}</span>
      <TaskLogButton :task-id="task.id" />
    </div>
  </div>
</template>
<style scoped>
.management-task {
  display: flex;
  justify-content: space-between;
  align-items: center;
  flex-wrap: wrap;
  gap: 12px;
  padding-top: 16px;
  border-top: 1px solid var(--border-color);
}
</style>
