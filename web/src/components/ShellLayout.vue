<script setup lang="ts">
import { computed, h, onMounted, onUnmounted, watch } from "vue";
import { useRoute, useRouter } from "vue-router";
import { NButton, NSelect, NTag, useDialog } from "naive-ui";
import { useSession } from "../stores/session";
import { useAction } from "../composables/action";
import { useFeedback } from "../composables/feedback";
import { useNodes } from "../stores/node";
import { liveDisconnected } from "../api/live";
import { currentOperation, operationVisible } from "../stores/operation";

const route = useRoute(),
  router = useRouter(),
  session = useSession();
const { run, busy } = useAction();
const { notification, notifyWarning, notifySuccess } = useFeedback();
const nodes = useNodes(),
  dialog = useDialog();
const canManageNodes = computed(() =>
  ["read", "nodes.manage"].every((scope) =>
    session.localMe?.scopes.includes(scope),
  ),
);
const currentNode = computed(() =>
  route.meta.localOnly || !nodes.selected ? "本机" : nodes.selected.name,
);
const isRemoteNode = computed(
  () => !route.meta.localOnly && !!nodes.selected,
);
const showNodeSelect = computed(
  () => canManageNodes.value && (nodes.connections.length > 0 || !!nodes.selected),
);
const hasNodeError = computed(
  () => !!nodes.error && !route.meta.localOnly,
);
const nodeOptions = computed(() => [
  { label: "本机", value: "" },
  ...nodes.connections
    .filter(
      (node) => !node.removed_at || node.id === nodes.selected?.connection,
    )
    .map((node) => ({
      label: node.name,
      value: node.id,
      disabled: !!node.removed_at || node.state === "removing",
    })),
]);
const title = computed(() => route.meta.title ?? "NginxPanel");
const links = computed(() =>
  router
    .getRoutes()
    .filter((item) => item.meta.nav)
    .sort((a, b) => (a.meta.order ?? 0) - (b.meta.order ?? 0))
    .map(({ path, meta }) => ({
      path,
      meta,
      active: route.path === path || route.meta.parent === path,
    })),
);
const groups = computed(() => {
  const result = new Map<string, typeof links.value>();
  for (const link of links.value) {
    const group = link.meta.group ?? "常用功能";
    if (!result.has(group)) result.set(group, []);
    result.get(group)!.push(link);
  }
  return [...result].map(([name, items]) => ({ name, items }));
});
async function logout() {
  await run(async () => {
    await session.logout();
    await router.push("/login");
  });
}
async function loadNodes() {
  if (canManageNodes.value) await run(() => nodes.load());
}
function selectNode(id: string) {
  if (nodes.switching || busy.value || route.meta.localOnly) return;
  dialog.warning({
    title: "切换服务器",
    content: "未保存的表单将被丢弃，当前查询和日志流将关闭。确认切换？",
    positiveText: "确认切换",
    negativeText: "取消",
    onPositiveClick: async () => {
      dialog.destroyAll();
      await run(() => nodes.select(id));
    },
  });
}

let lastNodeError = "";
watch(
  () => (route.meta.localOnly ? "" : nodes.error),
  (value) => {
    if (!value) {
      lastNodeError = "";
      return;
    }
    if (value === lastNodeError) return;
    lastNodeError = value;
    const target = nodes.selected?.connection;
    notification.error({
      title: "服务器连接异常",
      content: value,
      duration: 6500,
      action: target
        ? () =>
            h(
              NButton,
              {
                size: "small",
                secondary: true,
                onClick: () => selectNode(target),
              },
              { default: () => "重新检查连接" },
            )
        : undefined,
    });
  },
  { immediate: true },
);

let wasDisconnected = false;
watch(liveDisconnected, (disconnected) => {
  if (disconnected) {
    wasDisconnected = true;
    notifyWarning("实时更新已断开，正在尝试自动重连…", {
      key: "live-ws-status",
      dedupeMs: 6000,
    });
  } else if (wasDisconnected) {
    wasDisconnected = false;
    notifySuccess("实时更新连接已恢复", { key: "live-ws-recovered" });
  }
});

onMounted(() => {
  window.addEventListener("node-connections-changed", loadNodes);
  void loadNodes();
});
onUnmounted(() => {
  window.removeEventListener("node-connections-changed", loadNodes);
});
</script>

<template>
  <div class="app-shell">
    <aside class="sidebar">
      <router-link class="brand" to="/">
        <span class="brand-mark">N</span><span>Nginx<span class="brand-light">Panel</span></span>
      </router-link>
      <nav class="nav-list" aria-label="主导航">
        <div v-for="group in groups" :key="group.name" class="nav-group">
          <div class="sidebar-label">
            {{ group.name }}
          </div>
          <router-link
            v-for="link in group.items"
            :key="link.path"
            :to="link.path"
            class="nav-link"
            :class="{ active: link.active }"
          >
            <span class="nav-symbol">{{ link.meta.symbol }}</span>{{ link.meta.title }}
          </router-link>
        </div>
      </nav>
      <div class="sidebar-bottom">
        <span
          class="status-dot"
          :class="{
            'is-error': hasNodeError,
            'is-warning': !hasNodeError && liveDisconnected,
          }"
          aria-hidden="true"
        />
        <span class="sidebar-node-name" :title="currentNode">{{ currentNode }}</span>
        <span class="local-badge">{{ isRemoteNode ? "远程" : "本机" }}</span>
      </div>
    </aside>
    <div class="main-column">
      <header class="topbar">
        <span class="breadcrumb">控制台 <span>/</span> {{ title }}</span>
        <div class="topbar-right">
          <button
            v-if="hasNodeError"
            type="button"
            class="connection-pill is-error"
            :disabled="busy || nodes.switching"
            :title="nodes.error"
            @click="nodes.selected ? selectNode(nodes.selected.connection) : loadNodes()"
          >
            <span class="status-dot is-error" aria-hidden="true" />
            连接异常 · 点击重检
          </button>
          <span
            v-else-if="liveDisconnected"
            class="connection-pill is-warning"
          >
            <span class="status-dot is-warning" aria-hidden="true" />
            实时连接重连中
          </span>
          <NButton
            v-if="currentOperation"
            size="small"
            secondary
            @click="operationVisible = true"
          >
            操作进度
          </NButton>
          <NSelect
            v-if="showNodeSelect"
            aria-label="当前服务器"
            class="node-select"
            :value="route.meta.localOnly ? '' : (nodes.selected?.connection ?? '')"
            :options="nodeOptions"
            :disabled="!!route.meta.localOnly || nodes.switching || busy"
            @update:value="selectNode"
          />
          <NTag v-else size="small" :bordered="false">
            {{ currentNode }}
          </NTag>
          <span class="username">{{ session.me?.username }}</span>
          <NButton text @click="logout">
            退出
          </NButton>
        </div>
      </header>
      <main class="content">
        <div class="page-heading">
          <div>
            <h1>{{ title }}</h1>
          </div>
          <div id="page-heading-actions" />
        </div>
        <slot />
      </main>
      <footer class="footer">
        <span>NginxPanel</span>
        <span>{{ currentNode }}</span>
      </footer>
    </div>
  </div>
</template>
