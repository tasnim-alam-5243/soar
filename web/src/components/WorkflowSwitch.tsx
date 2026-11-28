import { useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { Power, PowerOff } from "lucide-react";
import { api, unwrap, type Workflow } from "@/lib/api";
import { requires, usePerms } from "@/lib/perms";
import { cn } from "@/lib/utils";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent } from "@/components/ui/dialog";
import { Switch } from "@/components/ui/input";
import { ErrorBox } from "@/components/common";

const UNFINISHED = "queued,running,waiting";

/** unfinished counts the executions of every version of a workflow name that have not ended. */
async function unfinished(name: string): Promise<number> {
  const versions = await unwrap(api().GET("/workflows", { params: { query: { name, limit: 200 } } }));
  const ids = versions.items.filter((w) => w.name === name).map((w) => w.id);
  if (!ids.length) return 0;
  const page = await unwrap(api().GET("/executions", { params: { query: { workflow_id: ids.join(","), status: UNFINISHED, limit: 200 } } }));
  return page.items.length;
}

/** WorkflowSwitch turns a workflow on or off. Off, alerts, schedules and route filters no
 *  longer start it (it can still be run by hand). Turning it off while executions are still
 *  running asks whether to stop them too. */
export function WorkflowSwitch({ wf, showLabel }: { wf: Workflow; showLabel?: boolean }) {
  const { can } = usePerms();
  const qc = useQueryClient();
  const on = !wf.disabled;
  const [asking, setAsking] = useState<number | null>(null); // running executions, while the dialog is open
  const m = useMutation({
    mutationFn: ({ enable, cancel }: { enable: boolean; cancel?: boolean }) =>
      unwrap(enable
        ? api().POST("/workflows/{id}/enable", { params: { path: { id: wf.id } } })
        : api().POST("/workflows/{id}/disable", { params: { path: { id: wf.id } }, body: { cancel_running: !!cancel } })),
    onSuccess: (r) => {
      qc.invalidateQueries({ queryKey: ["workflows"] });
      qc.invalidateQueries({ queryKey: ["workflow"] });
      setAsking(null);
      toast.success(r.enabled
        ? `${r.name} is on: alerts and schedules start it again`
        : `${r.name} is off${r.cancelled ? `; ${r.cancelled} running execution${r.cancelled > 1 ? "s" : ""} asked to stop` : ""}`);
    },
    onError: (e) => toast.error("Could not switch the workflow", { description: e instanceof Error ? e.message : String(e) }),
  });
  const allowed = can("workflows:write");
  const toggle = async () => {
    if (on) {
      const n = await unfinished(wf.name).catch(() => 0);
      if (n > 0) { setAsking(n); return; }
      m.mutate({ enable: false });
    } else {
      m.mutate({ enable: true });
    }
  };
  return (
    // the switch sits inside clickable rows: keep its clicks to itself
    <span
      className="inline-flex items-center gap-2 justify-self-start"
      title={allowed ? (on ? "On: alerts and schedules start it. Click to turn off." : "Off: only manual runs start it. Click to turn on.") : requires("workflows:write")}
      onClick={(e) => { e.preventDefault(); e.stopPropagation(); }}
    >
      <Switch
        checked={on}
        onChange={() => void toggle()}
        disabled={!allowed || m.isPending}
        label={on ? `Turn ${wf.name} off` : `Turn ${wf.name} on`}
      />
      {showLabel && <span className={cn("text-xs", on ? "text-good" : "text-fg-3")}>{on ? "On" : "Off"}</span>}
      {asking !== null && (
        <Dialog open onOpenChange={(o) => !o && setAsking(null)}>
          <DialogContent
            title={`Turn ${wf.name} off?`}
            description="Alerts, schedules and route filters will no longer start it. You can still run it by hand."
            footer={
              <>
                <Button variant="ghost" onClick={() => setAsking(null)}>Cancel</Button>
                <Button onClick={() => m.mutate({ enable: false })} loading={m.isPending && !m.variables?.cancel}><PowerOff /> Turn off</Button>
                <Button variant="danger" onClick={() => m.mutate({ enable: false, cancel: true })} loading={m.isPending && !!m.variables?.cancel}><Power /> Turn off and stop {asking} running</Button>
              </>
            }
          >
            <p className="text-sm text-fg-2">
              {asking} execution{asking > 1 ? "s are" : " is"} still running or waiting (for example on an approval). <b>Turn off</b> lets {asking > 1 ? "them" : "it"} finish; <b>Turn off and stop</b> cancels {asking > 1 ? "them" : "it"} too.
            </p>
            <ErrorBox error={m.error} className="mt-3" />
          </DialogContent>
        </Dialog>
      )}
    </span>
  );
}
