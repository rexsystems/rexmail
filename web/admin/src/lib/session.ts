import { useQuery, useQueryClient } from "@tanstack/react-query";

import { api, ApiError, type Me } from "@/lib/api";

/** Whether the signed-in account runs the whole server, not just some
 * domains. */
export function useIsServerAdmin() {
  const { data } = useMe();
  return data?.role === "admin";
}

/** Who is signed in, or null when nobody is. */
export function useMe() {
  return useQuery({
    queryKey: ["me"],
    queryFn: async () => {
      try {
        return await api.get<Me>("/me");
      } catch (e) {
        if (e instanceof ApiError && e.status === 401) return null;
        throw e;
      }
    },
    staleTime: 60_000,
    retry: false,
  });
}

export function useSignOut() {
  const client = useQueryClient();
  return async () => {
    try {
      await api.post("/auth/logout");
    } finally {
      client.clear();
      client.setQueryData(["me"], null);
    }
  };
}
