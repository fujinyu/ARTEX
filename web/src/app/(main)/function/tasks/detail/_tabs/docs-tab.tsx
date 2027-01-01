"use client";

import * as React from "react";

import { CircleAlertIcon, FileTextIcon, Trash2Icon, UploadIcon } from "lucide-react";
import { toast } from "sonner";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty";
import { Skeleton } from "@/components/ui/skeleton";
import { Spinner } from "@/components/ui/spinner";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { formatBytes, formatShortDateTime } from "@/lib/format";

import { type DocsUploadError, docsTabReducer, initialDocsTabState } from "../_state/docs-tab.reducer";

// Mirrors server/docextract.go projectDocExts; the server re-checks and answers 400.
const DOC_ACCEPT = ".md,.txt,.csv,.json,.yaml,.yml,.docx,.pdf";

// Project docs tab: operator background for the task (scope notes, API docs,
// architecture write-ups). Only metadata round-trips; the extracted text stays
// server-side for the agent's read_project_doc tool.
export function DocsTab({ taskId }: { taskId: string }) {
  const [state, dispatch] = React.useReducer(docsTabReducer, initialDocsTabState);
  const { items, error, uploadErrors, removeTarget } = state;
  const uploading = state.requests.upload.pending;
  const removing = state.requests.remove.pending;
  const fileInputRef = React.useRef<HTMLInputElement>(null);

  const load = React.useCallback(() => {
    api.projectDocs
      .list(taskId)
      .then((r) => dispatch({ type: "listLoaded", items: r.items ?? [] }))
      .catch((e) => dispatch({ type: "failed", error: (e as Error).message }));
  }, [taskId]);

  React.useEffect(() => {
    load();
  }, [load]);

  // Files upload one by one so a rejected document never blocks the rest of the batch.
  const upload = async (files: FileList | null) => {
    const selected = Array.from(files ?? []);
    if (selected.length === 0 || uploading) return;
    dispatch({ type: "request/started", key: "upload" });
    const errors: DocsUploadError[] = [];
    for (const file of selected) {
      try {
        await api.projectDocs.upload(taskId, file);
      } catch (e) {
        errors.push({ name: file.name, error: (e as Error).message });
      }
    }
    dispatch({ type: "uploadsSettled", errors });
    dispatch({ type: "request/finished", key: "upload" });
    if (fileInputRef.current) fileInputRef.current.value = "";
    const accepted = selected.length - errors.length;
    if (accepted > 0) {
      toast.success(t("{count} documents uploaded", { count: accepted }));
      load();
    }
  };

  const remove = async () => {
    if (!removeTarget) return;
    dispatch({ type: "request/started", key: "remove" });
    try {
      await api.projectDocs.remove(taskId, removeTarget.id);
      dispatch({ type: "removeTargetChanged", doc: null });
      load();
    } catch (e) {
      toast.error(t("Failed to remove: {error}", { error: (e as Error).message }));
    } finally {
      dispatch({ type: "request/finished", key: "remove" });
    }
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("Project docs")}</CardTitle>
        <CardDescription>
          {t(
            "Background for this task: scope notes, API docs, architecture write-ups. The agent reads them while it works. Up to 16 MiB per file, 20 files per task; .md, .txt, .csv, .json, .yaml, .yml, .docx, .pdf.",
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        {error ? <p className="text-destructive text-sm">{error}</p> : null}
        {uploadErrors.length > 0 && (
          <Alert variant="destructive">
            <CircleAlertIcon />
            <AlertTitle>{t("Some documents failed to upload")}</AlertTitle>
            <AlertDescription>
              <ul className="flex flex-col gap-1">
                {uploadErrors.map((failure) => (
                  <li key={`${failure.name}-${failure.error}`} className="flex flex-wrap items-baseline gap-1.5">
                    <code className="break-all font-mono text-xs">{failure.name}</code>
                    <span>{failure.error}</span>
                  </li>
                ))}
              </ul>
            </AlertDescription>
          </Alert>
        )}
        <input
          ref={fileInputRef}
          type="file"
          accept={DOC_ACCEPT}
          multiple
          className="hidden"
          onChange={(e) => void upload(e.target.files)}
        />
        <div>
          <Button variant="outline" size="sm" disabled={uploading} onClick={() => fileInputRef.current?.click()}>
            {uploading ? <Spinner data-icon="inline-start" /> : <UploadIcon data-icon="inline-start" />}
            {uploading ? t("Uploading…") : t("Upload documents")}
          </Button>
        </div>
        {items === null ? (
          <Skeleton className="h-24 w-full" />
        ) : items.length === 0 ? (
          <Empty>
            <EmptyHeader>
              <EmptyTitle>{t("No project documents")}</EmptyTitle>
              <EmptyDescription>
                {t("Upload the target's documents so the agent starts from the same background you have.")}
              </EmptyDescription>
            </EmptyHeader>
          </Empty>
        ) : (
          <div className="flex flex-col divide-y">
            {items.map((doc) => (
              <div key={doc.id} className="flex flex-wrap items-center gap-2 py-2.5">
                <FileTextIcon className="size-4 shrink-0 text-muted-foreground" />
                <code className="min-w-0 flex-1 truncate text-sm" title={doc.name}>
                  {doc.name}
                </code>
                {doc.ext ? <Badge variant="outline">{doc.ext.replace(/^\./, "")}</Badge> : null}
                <span className="text-muted-foreground text-xs tabular-nums">{formatBytes(doc.size_bytes)}</span>
                <span className="text-muted-foreground text-xs tabular-nums">
                  {formatShortDateTime(doc.created_at, { empty: "—" })}
                </span>
                <Button
                  size="icon"
                  variant="ghost"
                  className="size-7"
                  aria-label={t("Delete document")}
                  disabled={removing}
                  onClick={() => dispatch({ type: "removeTargetChanged", doc })}
                >
                  <Trash2Icon />
                </Button>
              </div>
            ))}
          </div>
        )}
      </CardContent>

      <AlertDialog
        open={removeTarget !== null}
        onOpenChange={(open) => !open && !removing && dispatch({ type: "removeTargetChanged", doc: null })}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t('Delete "{name}"?', { name: removeTarget?.name ?? "" })}</AlertDialogTitle>
            <AlertDialogDescription className="[overflow-wrap:anywhere]">
              {t("The document leaves the task context immediately. Re-upload it if the agent needs it again.")}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={removing}>{t("Cancel")}</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              disabled={removing}
              onClick={(event) => {
                event.preventDefault();
                void remove();
              }}
            >
              {removing ? <Spinner data-icon="inline-start" /> : <Trash2Icon data-icon="inline-start" />}
              {removing ? t("Deleting") : t("Delete")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </Card>
  );
}
