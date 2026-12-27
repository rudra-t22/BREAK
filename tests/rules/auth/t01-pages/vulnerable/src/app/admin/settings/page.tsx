"use client";

import { useEffect } from "react";
import { useRouter } from "next/navigation";
import { useUser } from "@/lib/use-user";

const AdminSettings = () => {
  const { user } = useUser();
  const router = useRouter();

  useEffect(() => {
    if (user?.role !== "admin") router.push("/");
  }, [user, router]);

  if (user?.role !== "admin") return null;
  return <h1>Don't share these settings</h1>;
};

export default AdminSettings;
