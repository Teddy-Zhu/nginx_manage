<route lang="json">
{ "meta": { "title": "登录", "public": true } }
</route>

<script setup lang="ts">
import { ref, computed, onMounted } from "vue";
import { useRouter } from "vue-router";
import { NButton, NInput, NForm, NFormItem } from "naive-ui";
import { useSession } from "../stores/session";
import { api } from "../api/client";
import { useAction } from "../composables/action";
import { useFeedback } from "../composables/feedback";

const session = useSession(),
  router = useRouter();
const { run, busy } = useAction();
const { notifyWarning } = useFeedback();
const username = ref(""),
  password = ref(""),
  token = ref("");
const bootstrap = computed(() => session.me?.bootstrap_required ?? false);
onMounted(() => {
  if (!session.me) {
    notifyWarning("暂时无法连接管理服务，请稍后重试。", {
      key: "login-service-offline",
    });
  }
});
async function submit() {
  await run(async () => {
    if (!session.me) await session.restore();
    if (bootstrap.value) {
      await api.bootstrap(token.value.trim(), username.value, password.value);
      token.value = "";
      await session.restore();
    }
    await session.login(username.value, password.value);
    password.value = "";
    await router.push("/");
  });
}
</script>

<template>
  <div class="login-page">
    <div class="login-decoration" aria-hidden="true">
      <div class="decoration-grid" />
      <div class="login-hero">
        <span class="brand-mark large">N</span>
        <h2>NginxPanel</h2>
        <p>轻量、可靠的 Linux Nginx 与服务器安全运维控制台。</p>
        <ul class="login-highlights">
          <li>反向代理、上游负载均衡与配置文件可视化管理</li>
          <li>HTTPS 证书申请、自动续期与网站安全防护</li>
          <li>主机防火墙、登录防护、监控告警与跨节点迁移</li>
        </ul>
      </div>
    </div>
    <div class="login-panel">
      <div class="login-card">
        <div class="eyebrow">
          NGINXPANEL
        </div>
        <h1>{{ bootstrap ? "初始化管理员" : "登录控制台" }}</h1>
        <p v-if="bootstrap" class="muted">
          使用安装时生成的一次性令牌创建管理员账户。
        </p>
        <n-form class="login-form" @submit.prevent="submit">
          <n-form-item v-if="bootstrap" label="一次性引导令牌">
            <n-input
              v-model:value="token"
              type="password"
              autocomplete="off"
              :maxlength="100"
            />
          </n-form-item>
          <n-form-item label="用户名">
            <n-input
              v-model:value="username"
              autofocus
              autocomplete="username"
              :maxlength="64"
              placeholder="输入管理员用户名"
            />
          </n-form-item>
          <n-form-item :label="bootstrap ? '设置密码（至少 6 个字符）' : '密码'">
            <n-input
              v-model:value="password"
              type="password"
              show-password-on="click"
              :autocomplete="bootstrap ? 'new-password' : 'current-password'"
              placeholder="输入密码"
            />
          </n-form-item>
          <n-button
            type="primary"
            size="large"
            block
            attr-type="submit"
            :loading="busy"
            :disabled="
              !username ||
                !password ||
                (bootstrap && (!token || [...password].length < 6))
            "
          >
            {{ bootstrap ? "创建管理员并登录" : "登录" }}
            <span class="login-submit-arrow">→</span>
          </n-button>
        </n-form>
      </div>
    </div>
  </div>
</template>
