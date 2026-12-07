<script setup lang="ts">
import {
  NConfigProvider,
  NMessageProvider,
  NNotificationProvider,
  NDialogProvider,
  NSpin,
  zhCN,
  dateZhCN,
  type GlobalThemeOverrides,
} from "naive-ui";
import { useRoute } from "vue-router";
import ShellLayout from "./components/ShellLayout.vue";
import SoftwareGate from "./components/SoftwareGate.vue";
import FrontendVersionNotice from "./components/FrontendVersionNotice.vue";
import OperationDialog from "./components/OperationDialog.vue";
import { useNodes } from "./stores/node";

const route = useRoute();
const nodes = useNodes();
const themeOverrides: GlobalThemeOverrides = {
  common: {
    primaryColor: "#087f68",
    primaryColorHover: "#0a967b",
    primaryColorPressed: "#066754",
    primaryColorSuppl: "#0a967b",
    infoColor: "#2563a8",
    infoColorHover: "#3374bd",
    infoColorPressed: "#1d4f8a",
    successColor: "#15805d",
    successColorHover: "#19976e",
    successColorPressed: "#11674b",
    warningColor: "#c27d16",
    warningColorHover: "#d88e1f",
    warningColorPressed: "#9f6610",
    errorColor: "#c2392b",
    errorColorHover: "#d64537",
    errorColorPressed: "#a12d21",
    textColorBase: "#1e2d24",
    textColor1: "#1e2d24",
    textColor2: "#44574c",
    textColor3: "#6b7c72",
    borderColor: "#e1e8e4",
    dividerColor: "#edf2ef",
    borderRadius: "8px",
    borderRadiusSmall: "6px",
    fontFamily: 'Inter, "Noto Sans SC", system-ui, -apple-system, sans-serif',
    fontFamilyMono: '"JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, monospace',
    fontSize: "14px",
    lineHeight: "1.6",
    heightMedium: "36px",
  },
  Card: {
    borderRadius: "12px",
    borderColor: "#e1e8e4",
    titleFontWeight: "600",
    titleFontSizeMedium: "15px",
    paddingMedium: "22px",
  },
  Alert: {
    borderRadius: "10px",
    fontSize: "13px",
    lineHeight: "1.55",
  },
  Tag: {
    borderRadius: "6px",
  },
  Tabs: {
    tabFontWeightActive: "600",
    tabGapMediumLine: "24px",
  },
  DataTable: {
    thColor: "#f6f9f7",
    thTextColor: "#506358",
    thFontWeight: "600",
    thPaddingMedium: "12px 16px",
    tdPaddingMedium: "13px 16px",
    tdColorHover: "#f8fbf9",
    borderColor: "#edf2ef",
    borderRadius: "8px",
  },
  Message: {
    borderRadius: "10px",
    padding: "11px 16px",
  },
  Notification: {
    borderRadius: "10px",
    padding: "16px 18px",
  },
};
</script>

<template>
  <n-config-provider
    :locale="zhCN"
    :date-locale="dateZhCN"
    :theme-overrides="themeOverrides"
  >
    <n-dialog-provider>
      <n-notification-provider placement="top-right" :max="4">
        <n-message-provider placement="top" :max="4">
          <FrontendVersionNotice />
          <OperationDialog v-if="!route.meta.public" />
          <router-view v-if="route.meta.public" />
          <shell-layout v-else>
            <SoftwareGate v-if="!nodes.switching" :key="`${nodes.generation}:${route.path}`" :software="route.meta.software">
              <router-view />
            </SoftwareGate>
            <section v-else class="surface software-required">
              <NSpin size="small" />
              <p class="muted">
                正在连接服务器…
              </p>
            </section>
          </shell-layout>
        </n-message-provider>
      </n-notification-provider>
    </n-dialog-provider>
  </n-config-provider>
</template>
