<route lang="json">
{
  "meta": {
    "title": "应用防火墙规则",
    "nav": false,
    "localOnly": true,
    "order": 0.72,
    "symbol": "↪",
    "parent": "/firewall-rules"
  }
}
</route>
<script setup lang="ts">
import { useLiveRefresh } from "../composables/live";
import { computed, onMounted, onUnmounted, ref, watch } from "vue";
import {
  NAlert,
  NButton,
  NDataTable,
  NSelect,
  NTag,
  useDialog,
  type DataTableColumns,
} from "naive-ui";
import {
  useNodeAPI,
  type FirewallPlan,
  type FirewallPlanInput,
  type FirewallRuntime,
  type FirewallPolicyView,
} from "../api/client";
import { useAction, useIdempotency } from "../composables/action";
import { useFeedback } from "../composables/feedback";
import { useRoute } from "vue-router";
import { useSession } from "../stores/session";

import DetailDialog from "../components/DetailDialog.vue";
import DockerPlanDetails from "../components/DockerPlanDetails.vue";

const route = useRoute();
const action = ref<FirewallPlanInput["action"]>(
    route.query.action === "remove" ? "remove" : "apply",
  ),
  managementDisabled = ref<boolean | null>(null);
const actions = [
  { label: "应用规则", value: "apply" },
  { label: "移除本应用规则", value: "remove" },
];
const api = useNodeAPI(),
  session = useSession(),
  dialog = useDialog(),
  { run, busy, message } = useAction(),
  { notifyError } = useFeedback(),
  keyFor = useIdempotency();
const view = ref<FirewallRuntime | null>(null),
  stored = ref<FirewallPolicyView | null>(null),
  plan = ref<FirewallPlan | null>(null),
  uncertain = ref(false),
  remaining = ref(0);
const showPlan = ref(false);
const controller = new AbortController();
watch(() => route.query.action, (value) => {
  action.value = value === "remove" ? "remove" : "apply";
  plan.value = null;
  showPlan.value = false;
});
const dockerTargets = ref<NonNullable<
  FirewallPlanInput["docker_targets"]
> | null>(null);
const canManage = computed(() =>
  ["read", "security.write"].every((scope) =>
    session.localMe?.scopes.includes(scope),
  ),
);
const operation = computed(() => view.value?.operation);
const preparation = computed(() => {
  const latest = view.value?.preparation;
  return latest && ["running", "cancelling"].includes(latest.state)
    ? latest
    : (plan.value?.preparation ?? latest);
});
const preparing = computed(
  () =>
    !!preparation.value &&
    ["running", "cancelling"].includes(preparation.value.state),
);
const planReady = computed(() => {
  const current = plan.value;
  return !!current && !preparing.value &&
    (!current.preparation || current.preparation.state === "ready");
});
const preparationStates = {
  running: "正在准备",
  cancelling: "正在取消",
  ready: "准备完成",
  failed: "准备失败",
  cancelled: "已取消",
};

const emptyInitial = computed(
  () =>
    view.value?.available &&
    view.value.confirmed_action === "none" &&
    (view.value.backend === "firewalld" ||
      view.value.backend === "ufw" ||
      view.value.backend === "iptables-nft" ||
      view.value.backend === "iptables-legacy" ||
      (view.value.kernel.available &&
        view.value.kernel.table_exists &&
        view.value.kernel.chains === 0 &&
        view.value.kernel.rules === 0)),
);
const canDisable = computed(
  () =>
    canManage.value &&
    !!session.localMe?.scopes.includes("system.write") &&
    view.value?.available &&
    (view.value.confirmed_action === "remove" ||
      (action.value === "remove" && emptyInitial.value)) &&
    managementDisabled.value === false,
);
const active = computed(
  () =>
    !!operation.value &&
    [
      "running",
      "waiting_confirmation",
      "compensating",
      "recovery_required",
    ].includes(operation.value.state),
);
const states: Record<string, string> = {
  running: "正在应用",
  waiting_confirmation: "等待新连接确认",
  compensating: "正在恢复",
  recovery_required: "需要恢复",
  succeeded: "已确认",
  rolled_back: "已恢复",
  failed: "未完成",
};
const protections: DataTableColumns<FirewallPlan["protections"][number]> = [
  {
    title: "保护入口",
    key: "service",
    render: (r) => (r.service === "ssh" ? "SSH" : "管理入口"),
  },
  {
    title: "地址族",
    key: "family",
    render: (r) => (r.family === "ipv4" ? "IPv4" : "IPv6"),
  },
  { title: "TCP 端口", key: "port" },
  {
    title: "来源",
    key: "sources",
    render: (r) => r.sources.join(", "),
    minWidth: 240,
    ellipsis: { tooltip: true },
  },
];
const reading = ref(false);
let timer: ReturnType<typeof setInterval> | undefined,
  closed = false;
function updateDeadline() {
  remaining.value = Math.max(
    0,
    (operation.value?.deadline ?? 0) - Math.floor(Date.now() / 1000),
  );
}
async function readRuntime() {
  if (closed || reading.value || !canManage.value) return;
  reading.value = true;
  try {
    const result = await api.firewallRuntime(controller.signal);
    if (closed) return;
    view.value = result;
    updateDeadline();
    if (result.operation && result.operation.plan_id === plan.value?.id && uncertain.value) {
      uncertain.value = false;
      showPlan.value = false;
    }
    const pending = result.preparation;
    if (pending && ["running", "cancelling"].includes(pending.state))
      action.value = pending.action;
    if (
      pending &&
      pending.action === action.value &&
      (["running", "cancelling"].includes(pending.state) ||
        pending.action === "remove" ||
        pending.version === stored.value?.version) &&
      (plan.value?.id !== pending.id ||
        plan.value?.preparation?.state !== pending.state) &&
      ["running", "cancelling", "ready"].includes(pending.state)
    ) {
      plan.value = await api.planFirewall(
        {
          action: pending.action,
          version: pending.version,
          preparation_id: pending.id,
        },
        controller.signal,
      );
    } else if (plan.value && pending && plan.value.id === pending.id) {
      plan.value = { ...plan.value, preparation: pending };
    }
  } catch (cause) {
    if (!closed) notifyError(cause, { key: "firewall-apply-runtime" });
  } finally {
    reading.value = false;
  }
}
async function load() {
  await run(async () => {
    const [desired, modules] = await Promise.allSettled([
      api.firewallPolicy(controller.signal),
      api.modules(controller.signal),
    ]);
    if (closed) return;
    if (desired.status === "fulfilled") {
      if (stored.value?.version !== desired.value.version)
        dockerTargets.value = null;
      stored.value = desired.value;
      if (
        plan.value?.action === "apply" &&
        plan.value.version !== desired.value.version
      )
        plan.value = null;
    } else stored.value = null;
    if (modules.status === "fulfilled") {
      const module = modules.value.find((item) => item.id === "firewall");
      managementDisabled.value = module ? !module.enabled : null;
    } else managementDisabled.value = null;
    await readRuntime();
    if (desired.status === "rejected") throw desired.reason;
    if (modules.status === "rejected") throw modules.reason;
  });
}
function setAction(value: FirewallPlanInput["action"]) {
  action.value = value;
  plan.value = null;
  dockerTargets.value = null;
  showPlan.value = false;
}
function bindDocker(
  targets: NonNullable<FirewallPlanInput["docker_targets"]> | null,
) {
  dockerTargets.value = targets;
  const current = plan.value;
  if (current?.docker) {
    plan.value = {
      ...current,
      can_apply: false,
      program_hash: "",
      transaction_hash: "",
      transaction_bytes: 0,
      iptables: null,
      generated_rules: current.docker.host_generated_rules,
      docker: {
        ...current.docker,
        compiled: false,
        transition: null,
        bindings: [],
        bindings_hash: "",
        program_hash: "",
        program_bytes: 0,
        generated_rules: 0,
        entries: [],
        entries_truncated: false,
        reason: "目标绑定已修改，请重新生成计划",
      },
    };
  }
}
async function reloadDocker() {
  dockerTargets.value = null;
  plan.value = null;
  await generate();
}
async function generate() {
  const version =
    action.value === "remove"
      ? view.value?.confirmed_version
      : stored.value?.version;
  if (!version) return;
  await run(async () => {
    plan.value = await api.planFirewall(
      {
        action: action.value,
        version,
        ...(action.value === "apply" && dockerTargets.value
          ? { docker_targets: dockerTargets.value }
          : {}),
      },
      controller.signal,
    );
    uncertain.value = false;
    showPlan.value = true;
  });
}
async function cancelPreparation() {
  const current = preparation.value;
  if (!current || !preparing.value) return;
  await run(async () => {
    plan.value = await api.planFirewall(
      {
        action: current.action,
        version: current.version,
        preparation_id: current.id,
        cancel_preparation: true,
      },
      controller.signal,
    );
  });
}
async function disableManagement() {
  if (!canDisable.value) return;
  const operationID = view.value?.confirmed_operation_id;
  await run(async () => {
    await api.setModule("firewall", false, {
      firewall_rules: "remove",
      ...(operationID ? { firewall_operation_id: operationID } : {}),
    });
    managementDisabled.value = true;
  }, "防火墙管理已停用，已保存的规则保留");
}
async function submit() {
  const current = plan.value;
  if (!current?.can_apply) return;
  const input = {
    action: current.action,
    plan_id: current.id,
    version: current.version,
  };
  await run(async () => {
    uncertain.value = true;
    const result = await api.applyFirewall(input, keyFor(input));
    if (closed) return;
    if (view.value)
      view.value = { ...view.value, available: false, operation: result };
    uncertain.value = false;
    showPlan.value = false;
    updateDeadline();
    await readRuntime();
  });
}
function apply() {
  if (!plan.value?.can_apply) return;
  if (uncertain.value) {
    void submit();
    return;
  }
  dialog.warning({
    title:
      plan.value?.action === "remove"
        ? "移除本应用防火墙规则"
        : "应用防火墙策略",
    content:
      plan.value?.action === "remove"
        ? "将移除本系统管理的防火墙规则及入口保护，保留已保存配置，其他来源规则继续生效。请在 120 秒内通过新的管理连接确认，超时将恢复原规则。"
        : "将应用已保存规则并保护管理与 SSH 入口。请在 120 秒内通过新的管理连接确认，连接中断或超时将恢复原规则。",
    positiveText: "执行",
    negativeText: "取消",
    onPositiveClick: submit,
  });
}
async function decide(action: "confirm" | "rollback") {
  const current = operation.value;
  if (!current) return;
  await run(async () => {
    const result = await api.decideFirewall(current.id, action);
    if (view.value) view.value = { ...view.value, operation: result };
    await readRuntime();
    if (action === "confirm" && result.state === "succeeded")
      message.success("防火墙变更已确认");
    else if (result.state === "rolled_back")
      message.warning(result.error || "变更已恢复，请重新生成计划");
    else message.info(`操作状态：${states[result.state] ?? result.state}`);
  });
}
onMounted(() => {
  void load();
  timer = setInterval(updateDeadline, 1000);
});
onUnmounted(() => {
  closed = true;
  controller.abort();
  if (timer) clearInterval(timer);
});
useLiveRefresh(api, ["firewall"], readRuntime, () => reading.value);
</script>
<template>
  <Teleport defer to="#page-heading-actions">
    <div class="actions">
      <n-button :disabled="busy || !canManage" @click="load">
        刷新状态
      </n-button>
      <n-button
        type="primary"
        :disabled="
          busy ||
            !canManage ||
            !view?.can_plan ||
            (action === 'apply'
              ? !stored?.version || managementDisabled !== false
              : view?.confirmed_action !== 'apply') ||
            active ||
            uncertain ||
            preparing
        "
        @click="generate"
      >
        生成{{ action === "remove" ? "移除" : "应用" }}计划
      </n-button>
    </div>
  </Teleport>
  <div class="page-stack">
    <section class="surface page-stack">
      <div class="toolbar">
        <h3>执行动作</h3>
        <div class="action-select">
          <n-select
            :value="action"
            :options="actions"
            :disabled="busy || active || uncertain || preparing"
            aria-label="防火墙动作"
            @update:value="setAction"
          />
        </div>
      </div>
      <n-alert v-if="!canManage" type="warning" :bordered="false">
        需要读取和安全写入权限。
      </n-alert>
      <n-alert v-if="view?.reason" type="warning" :bordered="false">
        暂时无法应用规则。<RouterLink to="/management-listener">
          检查安全访问设置
        </RouterLink>
      </n-alert>
      <n-alert type="info" :bordered="false">
        修改后需在 120 秒内确认连接正常，超时自动恢复。请通过<RouterLink
          to="/management-listener"
        >
          安全管理入口
        </RouterLink>访问面板后应用规则。云服务器还需放行对应的安全组端口。
      </n-alert>
    </section>
    <section v-if="view" class="surface page-stack">
      <h3>当前规则状态</h3>
      <p v-if="stored?.version">
        <template v-if="view.confirmed_action === 'apply'">
          {{
            view.confirmed_version === stored.version ? "已生效" : "有修改待应用"
          }}
        </template>
        <template v-else-if="view.confirmed_action === 'remove'">
          规则已移除
        </template>
        <template v-else>
          尚未应用
        </template>
      </p>
      <p v-else class="muted">
        尚未添加规则。<RouterLink to="/firewall-rules">
          添加规则
        </RouterLink>
      </p>
      <n-data-table
        v-if="view.protections.length"
        :columns="protections"
        :data="view.protections"
        :pagination="{ pageSize: 10 }"
        :scroll-x="650"
      />
      <n-alert
        v-if="action === 'remove' && emptyInitial"
        type="info"
        :bordered="false"
        class="notice"
      >
        当前授权范围内无已确认规则需要移除。
      </n-alert>
      <n-button v-if="canDisable" :disabled="busy" @click="disableManagement">
        停用防火墙管理
      </n-button>
      <p v-if="managementDisabled" class="muted">
        防火墙管理已停用。
      </p>
      <p v-if="view.confirmed_action === 'remove'" class="muted">
        本面板添加的规则已移除，已保存的配置保留。其他来源的防火墙规则继续生效。
      </p>
    </section>

    <section v-if="preparation" class="surface page-stack">
      <div class="page-toolbar">
        <h3>检查防火墙规则</h3>
        <n-tag
          :type="
            preparation.state === 'ready'
              ? 'success'
              : preparation.state === 'failed'
                ? 'error'
                : 'info'
          "
        >
          {{ preparationStates[preparation.state] }}
        </n-tag>
      </div>
      <p>
        已核对 {{ preparation.completed_commands }} /
        {{ preparation.total_commands }} 步
      </p>
      <p v-if="preparing" class="muted">
        准备期间尚未应用规则。截止时间
        {{ new Date(preparation.deadline * 1000).toLocaleString() }}
      </p>
      <p v-if="preparation.error" class="status-note is-warning">
        {{ preparation.error }}
      </p>
      <n-button
        v-if="preparing"
        :disabled="busy || preparation.state === 'cancelling'"
        @click="cancelPreparation"
      >
        取消准备
      </n-button>
    </section>
    <section v-if="plan && planReady" class="surface">
      <div class="page-toolbar">
        <h3>{{ plan.action === "remove" ? "移除" : "应用" }}计划</h3>
        <div class="button-row">
          <NTag type="info">
            {{ plan.action === "remove" ? "移除本系统规则" : plan.generated_rules + " 条规则" }}
          </NTag>
          <NButton @click="showPlan = true">
            查看计划
          </NButton>
        </div>
      </div>
    </section>
    <DetailDialog
      :show="showPlan && planReady"
      :title="plan?.action === 'remove' ? '移除规则计划' : '应用规则计划'"
      :busy="busy"
      width="1000px"
      @update:show="showPlan = $event"
    >
      <div v-if="plan" class="page-stack">
        <dl>
          <dt>管理监听</dt>
          <dd>{{ plan.listener }}</dd>
          <dt>当前来源</dt>
          <dd>{{ plan.control_source }}</dd>
          <dt>SSH 配置</dt>
          <dd>
            {{
              plan.ssh_profile === "openssh" ? "OpenSSH" : "本机已确认无 SSH 保护"
            }}
          </dd>
          <dt>SSH 监听</dt>
          <dd>{{ plan.ssh_listeners.join(", ") || "未观察到" }}</dd>
          <dt>计划有效期</dt>
          <dd>{{ new Date(plan.expires_at * 1000).toLocaleString() }}</dd>
        </dl>
        <DockerPlanDetails
          v-if="plan.docker && stored"
          :plan="plan.docker"
          :targets="dockerTargets"
          :policy="stored.policy"
          :disabled="busy || !canManage || active"
          @change="bindDocker"
          @reload="reloadDocker"
        />

        <n-data-table
          :columns="protections"
          :data="plan.protections"
          :pagination="{ pageSize: 10 }"
          :scroll-x="650"
        />
        <p class="muted">
          请核对以上连接保护。执行后需通过新连接确认；云安全组和其他系统规则仍可能影响访问。
        </p>
      </div>
      <template #actions>
        <n-button
          v-if="plan"
          type="warning"
          :disabled="
            busy ||
              !plan.can_apply ||
              !canManage ||
              active ||
              operation?.plan_id === plan.id ||
              (!uncertain && Date.now() / 1000 >= plan.expires_at)
          "
          @click="apply"
        >
          {{ uncertain ? "确认操作进度" : "确认应用" }}
        </n-button>
      </template>
    </DetailDialog>
    <n-alert v-if="uncertain" type="warning" :bordered="false">
      执行结果尚未取得。请保留本页，通过原请求查询或重送；未确认的变更会自动恢复。
    </n-alert>
    <section v-if="operation" class="surface page-stack">
      <div class="page-toolbar">
        <h3>运行操作</h3>
        <n-tag :type="operation.state === 'succeeded' ? 'success' : 'warning'">
          {{
            states[operation.state] ?? operation.state
          }}
        </n-tag>
      </div>
      <p>
        {{ operation.action === "remove" ? "移除" : "应用" }} · 操作
        {{ operation.id }}
      </p>
      <p v-if="operation.error" class="status-note is-warning">
        {{ operation.error }}
      </p>
      <p v-if="operation.state === 'waiting_confirmation'">
        剩余
        {{ remaining }} 秒。变更已关闭原管理连接，确认请求必须使用生效后新建的
        TCP/TLS 连接。
      </p>
      <div v-if="operation.state === 'waiting_confirmation' || active" class="actions">
        <n-button
          v-if="operation.state === 'waiting_confirmation'"
          type="primary"
          :disabled="busy || !canManage || remaining <= 0"
          @click="decide('confirm')"
        >
          确认当前管理连接
        </n-button>
        <n-button
          v-if="active"
          :disabled="busy || !canManage"
          @click="decide('rollback')"
        >
          恢复最后确认策略
        </n-button>
      </div>
      <n-alert
        v-if="operation.action === 'remove' && operation.state === 'succeeded'"
        type="info"
        :bordered="false"
      >
        本应用规则已确认移除。已保存的规则保留，重新应用需生成新计划。
      </n-alert>
      <p v-if="operation.state === 'succeeded'" class="muted">
        确认来源：{{ operation.confirmed_source }} · 确认范围：目标管理监听
      </p>
    </section>
  </div>
</template>
<style scoped>
.action-select {
  width: 220px;
  max-width: 100%;
}
dl {
  display: grid;
  grid-template-columns: 110px minmax(0, 1fr);
  gap: 10px;
}
dt {
  color: var(--text-muted);
}
dd {
  margin: 0;
  overflow-wrap: anywhere;
}
</style>
