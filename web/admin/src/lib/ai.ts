// Help from Claude in the webmail: whether it's there and on for this
// person.

import { useQuery } from "@tanstack/react-query";

import { api } from "@/lib/api";

export interface AiState {
  /** Turned on for the server, with a working key. */
  available: boolean;
  /** Turned on by this person. */
  enabled: boolean;
  model: string;
  daily_limit: number;
  used_today: number;
  max_input_bytes: number;
}

export function useAi() {
  return useQuery({
    queryKey: ["ai"],
    queryFn: () => api.get<AiState>("/me/ai"),
    staleTime: 5 * 60_000,
  });
}
