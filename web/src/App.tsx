import { lazy, Suspense, useMemo } from 'react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { App as AntdApp, ConfigProvider, Spin, theme as antdTheme } from 'antd';
import type { ThemeConfig } from 'antd';
import enUS from 'antd/locale/en_US';
import zhCN from 'antd/locale/zh_CN';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router';
import { I18nProvider, useI18n } from './i18n';
import { ThemeProvider, useTheme } from './theme';
import { THEME_COLORS } from './theme/prefs';

const CapturesPage = lazy(() => import('./pages/CapturesPage'));
const Workspace = lazy(() => import('./pages/workspace'));
const AppCredentials = lazy(() => import('./pages/workspace/AppCredentials'));
const AppDNS = lazy(() => import('./pages/workspace/AppDNS'));
const AppFiles = lazy(() => import('./pages/workspace/AppFiles'));
const AppHTTP = lazy(() => import('./pages/workspace/AppHTTP'));
const AppTLS = lazy(() => import('./pages/workspace/AppTLS'));
const Charts = lazy(() => import('./pages/workspace/Charts'));
const Conversations = lazy(() => import('./pages/workspace/Conversations'));
const Flows = lazy(() => import('./pages/workspace/Flows'));
const HelpPage = lazy(() => import('./pages/HelpPage'));
const Hosts = lazy(() => import('./pages/workspace/Hosts'));
const Intel = lazy(() => import('./pages/workspace/Intel'));
const Layers = lazy(() => import('./pages/workspace/Layers'));
const Overview = lazy(() => import('./pages/workspace/Overview'));
const Packets = lazy(() => import('./pages/workspace/Packets'));
const Report = lazy(() => import('./pages/workspace/Report'));
const Security = lazy(() => import('./pages/workspace/Security'));
const Topology = lazy(() => import('./pages/workspace/Topology'));
const TcpdumpGenerator = lazy(() => import('./pages/workspace/Tools/Tcpdump'));

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      retry: 1,
      refetchOnWindowFocus: false,
    },
  },
});

function AppShell() {
  const { lang } = useI18n();
  const { theme } = useTheme();
  const colors = THEME_COLORS[theme];
  const antdConfig = useMemo<ThemeConfig>(
    () => ({
      algorithm: theme === 'dark' ? antdTheme.darkAlgorithm : antdTheme.defaultAlgorithm,
      token: {
        colorBgLayout: colors.layout,
        colorBgContainer: colors.container,
        colorBgElevated: colors.elevated,
        colorBorderSecondary: colors.border,
        colorText: colors.text,
        colorTextSecondary: colors.textSecondary,
        colorPrimary: colors.accent,
        borderRadius: 6,
      },
    }),
    [theme, colors],
  );
  return (
    <ConfigProvider
      locale={lang === 'en' ? enUS : zhCN}
      button={{ autoInsertSpace: false }}
      theme={antdConfig}
    >
      <AntdApp>
        <QueryClientProvider client={queryClient}>
          <BrowserRouter>
            <Suspense
              fallback={
                <div className="page" style={{ alignItems: 'center', justifyContent: 'center' }}>
                  <Spin />
                </div>
              }
            >
              <Routes>
                <Route path="/" element={<CapturesPage />} />
                <Route path="/help" element={<HelpPage />} />
                <Route path="/captures/:id" element={<Workspace />}>
                  <Route index element={<Navigate to="overview" replace />} />
                  <Route path="overview" element={<Overview />} />
                  <Route path="packets" element={<Packets />} />
                  <Route path="layers" element={<Layers />} />
                  <Route path="conversations" element={<Conversations />} />
                  <Route path="flows" element={<Flows />} />
                  <Route path="charts" element={<Charts />} />
                  <Route path="topology" element={<Topology />} />
                  <Route path="app/dns" element={<AppDNS />} />
                  <Route path="app/http" element={<AppHTTP />} />
                  <Route path="app/tls" element={<AppTLS />} />
                  <Route path="app/credentials" element={<AppCredentials />} />
                  <Route path="app/files" element={<AppFiles />} />
                  <Route path="hosts" element={<Hosts />} />
                  <Route path="security" element={<Security />} />
                  <Route path="intel" element={<Intel />} />
                  <Route path="report" element={<Report />} />
                  <Route path="tools/tcpdump" element={<TcpdumpGenerator />} />
                </Route>
                <Route path="*" element={<Navigate to="/" replace />} />
              </Routes>
            </Suspense>
          </BrowserRouter>
        </QueryClientProvider>
      </AntdApp>
    </ConfigProvider>
  );
}

export function App() {
  return (
    <ThemeProvider>
      <I18nProvider>
        <AppShell />
      </I18nProvider>
    </ThemeProvider>
  );
}
