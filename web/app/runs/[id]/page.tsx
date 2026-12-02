import { RunConsole } from "@/components/run-console";

export default async function RunPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  return <RunConsole runId={id} />;
}
