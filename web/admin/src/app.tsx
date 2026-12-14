import { useQueryClient } from "@tanstack/react-query";
import { useEffect } from "react";
import {
  Navigate,
  Route,
  Routes,
  useLocation,
  useNavigate,
} from "react-router";

import { Layout } from "@/components/layout";
import { Skeleton } from "@/components/ui/skeleton";
import { setUnauthorizedHandler } from "@/lib/api";
import { useMe } from "@/lib/session";
import { AccountsPage } from "@/pages/accounts";
import { AddressesPage } from "@/pages/addresses";
import { AliasesPage } from "@/pages/aliases";
import { ApiDocsPage } from "@/pages/api-docs";
import { ApiKeysPage } from "@/pages/api-keys";
import { AuditPage } from "@/pages/audit";
import { BackupsPage } from "@/pages/backups";
import { DmarcPage } from "@/pages/dmarc";
import { DomainDnsPage } from "@/pages/domain-dns";
import { DomainsPage } from "@/pages/domains";
import { CalendarsPage } from "@/pages/calendars";
import { FiltersPage } from "@/pages/filters";
import { ScheduledPage } from "@/pages/scheduled";
import { LoginPage } from "@/pages/login";
import { LogsPage } from "@/pages/logs";
import { MailImportPage } from "@/pages/mail-import";
import { MailPage } from "@/pages/mail";
import { OverviewPage } from "@/pages/overview";
import { RelaysPage } from "@/pages/relays";
import { LimitsPage } from "@/pages/limits";
import { ForwardingPage } from "@/pages/forwarding";
import { ResourcesPage } from "@/pages/resources";
import { TlsPage } from "@/pages/tls";
import { TemporaryAddressesPage } from "@/pages/temporary-addresses";
import { AiPage } from "@/pages/ai";
import { NotificationsPage } from "@/pages/notifications";
import { WebhooksPage } from "@/pages/webhooks";
import { EncryptionKeysPage } from "@/pages/encryption-keys";
import { MailingListPage, MailingListsPage } from "@/pages/mailing-lists";
import { SearchPage } from "@/pages/search";
import { SecurityPage } from "@/pages/security";
import { QuarantinePage, SpamAdminPage, SpamPage } from "@/pages/spam";

export function App() {
  const { data: me, isLoading, isError, error } = useMe();
  const client = useQueryClient();
  const navigate = useNavigate();
  const location = useLocation();

  useEffect(() => {
    setUnauthorizedHandler(() => {
      client.setQueryData(["me"], null);
      navigate("/login", { replace: true });
    });
  }, [client, navigate]);

  if (isLoading) {
    return (
      <div className="grid min-h-svh place-items-center">
        <Skeleton className="h-6 w-40" />
      </div>
    );
  }
  if (isError) {
    return (
      <div className="grid min-h-svh place-items-center p-8 text-center">
        <div>
          <p className="font-medium">The panel can't reach the server.</p>
          <p className="mt-1 text-sm text-muted-foreground">{error.message}</p>
        </div>
      </div>
    );
  }

  if (!me) {
    return (
      <Routes>
        <Route path="/login" element={<LoginPage />} />
        <Route
          path="*"
          element={
            <Navigate to="/login" replace state={{ from: location.pathname }} />
          }
        />
      </Routes>
    );
  }

  const admin = me.role === "admin";
  const manager = admin || me.manages.length > 0;
  const home = admin ? "/" : manager ? "/accounts" : "/mail";
  return (
    <Routes>
      <Route path="/login" element={<Navigate to={home} replace />} />
      <Route element={<Layout me={me} />}>
        {admin && (
          <>
            <Route index element={<OverviewPage />} />
            <Route path="relays" element={<RelaysPage />} />
            <Route path="forwarding" element={<ForwardingPage />} />
            <Route path="tls" element={<TlsPage />} />
            <Route path="spam/server" element={<SpamAdminPage />} />
            <Route path="backups" element={<BackupsPage />} />
            <Route path="logs" element={<LogsPage />} />
            <Route path="audit" element={<AuditPage />} />
          </>
        )}
        {manager && (
          <>
            <Route path="domains" element={<DomainsPage />} />
            <Route path="domains/:name" element={<DomainDnsPage />} />
            <Route path="dmarc" element={<DmarcPage />} />
            <Route path="accounts" element={<AccountsPage />} />
            <Route path="aliases" element={<AliasesPage />} />
            <Route path="addresses" element={<AddressesPage />} />
            <Route path="resources" element={<ResourcesPage />} />
            <Route path="limits" element={<LimitsPage />} />
          </>
        )}
        <Route path="mail" element={<MailPage />} />
        <Route path="mail/:folder" element={<MailPage />} />
        <Route path="mail/:folder/:uid" element={<MailPage />} />
        <Route path="security" element={<SecurityPage />} />
        <Route path="api-keys" element={<ApiKeysPage />} />
        <Route path="api-docs" element={<ApiDocsPage />} />
        <Route path="search" element={<SearchPage />} />
        <Route path="calendars" element={<CalendarsPage />} />
        <Route path="import" element={<MailImportPage />} />
        <Route path="filters" element={<FiltersPage />} />
        <Route path="scheduled" element={<ScheduledPage />} />
        <Route
          path="temporary-addresses"
          element={<TemporaryAddressesPage />}
        />
        <Route path="webhooks" element={<WebhooksPage />} />
        <Route path="notifications" element={<NotificationsPage />} />
        <Route path="encryption-keys" element={<EncryptionKeysPage />} />
        <Route path="ai" element={<AiPage />} />
        <Route path="mailing-lists" element={<MailingListsPage />} />
        <Route path="mailing-lists/:id" element={<MailingListPage />} />
        <Route path="spam" element={<SpamPage />} />
        <Route path="quarantine" element={<QuarantinePage />} />
        <Route path="*" element={<Navigate to={home} replace />} />
      </Route>
    </Routes>
  );
}
