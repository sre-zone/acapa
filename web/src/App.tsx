import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { App as AntdApp, ConfigProvider, theme } from 'antd';
import enUS from 'antd/locale/en_US';
import zhCN from 'antd/locale/zh_CN';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router';
import { I18nProvider, useI18n } from './i18n';
import CapturesPage from './pages/CapturesPage';
import Workspace from './pages/workspace';
import AppCredentials from './pages/workspace/AppCredentials';
import AppDNS from './pages/workspace/AppDNS';
import AppFiles from './pages/workspace/AppFiles';
import AppHTTP from './pages/workspace/AppHTTP';
import AppTLS from './pages/workspace/AppTLS';
import Charts from './pages/workspace/Charts';
import Conversations from './pages/workspace/Conversations';
import Flows from './pages/workspace/Flows';
import HelpPage from './pages/HelpPage';
import Hosts from './pages/workspace/Hosts';
import Intel from './pages/workspace/Intel';
import Layers from './pages/workspace/Layers';
import Overview from './pages/workspace/Overview';
import Packets from './pages/workspace/Packets';
import Report from './pages/workspace/Report';
import Security from './pages/workspace/Security';
import Topology from './pages/workspace/Topology';
import TcpdumpGenerator from './pages/workspace/Tools/Tcpdump';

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
  return (
    <ConfigProvider
      locale={lang === 'en' ? enUS : zhCN}
      button={{ autoInsertSpace: false }}
      theme={{
        algorithm: theme.darkAlgorithm,
        token: {
          colorBgLayout: '#0f1216',
          colorBgContainer: '#161b22',
          colorBgElevated: '#1c222b',
          colorBorderSecondary: '#2a313a',
          colorText: '#c9d1d9',
          colorTextSecondary: '#8b949e',
          colorPrimary: '#3b82f6',
          borderRadius: 6,
        },
      }}
    >
      <AntdApp>
        <QueryClientProvider client={queryClient}>
          <BrowserRouter>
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
          </BrowserRouter>
        </QueryClientProvider>
      </AntdApp>
    </ConfigProvider>
  );
}

export function App() {
  return (
    <I18nProvider>
      <AppShell />
    </I18nProvider>
  );
}
