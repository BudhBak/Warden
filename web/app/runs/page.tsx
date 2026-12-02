import { Suspense } from "react";
import { RunsHistory } from "@/components/runs-history";

export default function RunsPage() {
  return (
    <Suspense>
      <RunsHistory />
    </Suspense>
  );
}
