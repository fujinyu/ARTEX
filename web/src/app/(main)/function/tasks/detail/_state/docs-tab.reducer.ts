import {
  createRequests,
  isRequestAction,
  type RequestAction,
  type Requests,
  requestReducer,
} from "@/lib/reducers/request";
import { setSlice } from "@/lib/reducers/slice";
import type { TaskProjectDoc } from "@/lib/types";

/** Named requests of the tab: a batch upload and one document deletion. */
export type DocsRequest = "upload" | "remove";

/** Per-file failure of the last upload batch; the server message is shown verbatim. */
export type DocsUploadError = { name: string; error: string };

export type DocsTabState = {
  /** Null until the first load succeeds. */
  items: TaskProjectDoc[] | null;
  /** Last load or delete error. Upload failures go to `uploadErrors` instead. */
  error: string;
  /** Failures of the most recent upload batch, one line per rejected file. */
  uploadErrors: DocsUploadError[];
  /** Document pending deletion; drives the confirmation dialog. */
  removeTarget: TaskProjectDoc | null;
  requests: Requests<DocsRequest>;
};

export type DocsTabAction =
  | RequestAction<DocsRequest>
  | { type: "listLoaded"; items: TaskProjectDoc[] }
  | { type: "failed"; error: string }
  | { type: "uploadsSettled"; errors: DocsUploadError[] }
  | { type: "removeTargetChanged"; doc: TaskProjectDoc | null };

export const initialDocsTabState: DocsTabState = {
  items: null,
  error: "",
  uploadErrors: [],
  removeTarget: null,
  requests: createRequests<DocsRequest>(["upload", "remove"]),
};

export function docsTabReducer(state: DocsTabState, action: DocsTabAction): DocsTabState {
  if (isRequestAction<DocsRequest>(action)) {
    const requests = requestReducer(state.requests, action);
    // A fresh upload batch replaces the previous one's per-file errors, the way
    // request/started clears the request's own error.
    if (action.type === "request/started" && action.key === "upload") return { ...state, requests, uploadErrors: [] };
    return setSlice(state, "requests", requests);
  }
  switch (action.type) {
    case "listLoaded":
      // Uploads refresh the whole list; an identical one keeps the state object so React bails out.
      if (!state.error && JSON.stringify(state.items) === JSON.stringify(action.items)) return state;
      return { ...state, items: action.items, error: "" };
    case "failed":
      return { ...state, error: action.error };
    case "uploadsSettled":
      return { ...state, uploadErrors: action.errors };
    case "removeTargetChanged":
      return {
        ...state,
        removeTarget: action.doc,
        requests: requestReducer<DocsRequest>(state.requests, { type: "request/errorCleared", key: "remove" }),
      };
  }
}
