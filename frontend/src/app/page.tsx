import { redirect } from "next/navigation";

/** The alert queue is the analyst's home screen. */
export default function Home() {
  redirect("/alerts");
}
