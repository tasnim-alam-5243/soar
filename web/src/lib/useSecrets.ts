import { useQuery } from "@tanstack/react-query";
import { api, unwrap } from "@/lib/api";
import { usePerms } from "@/lib/perms";

/** The stored secrets the caller may see: names, scopes and timestamps only (values never leave the server). */
export function useSecretNames() {
  const { can } = usePerms();
  return useQuery({
    queryKey: ["secrets"],
    queryFn: () => unwrap(api().GET("/secrets", { params: { query: { limit: 200 } } })), // the API's page maximum
    enabled: can("secrets:read_metadata"),
  });
}
