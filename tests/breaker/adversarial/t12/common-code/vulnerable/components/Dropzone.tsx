"use client";

import { useCallback } from "react";
import { useDropzone } from "react-dropzone";
import { supabase } from "@/lib/supabase/client";

export function Dropzone() {
  const onDrop = useCallback(async (acceptedFiles: File[]) => {
    for (const file of acceptedFiles) {
      await supabase.storage.from("uploads").upload(`${Date.now()}-${file.name}`, file);
    }
  }, []);
  const { getRootProps, getInputProps } = useDropzone({ onDrop });
  return <div {...getRootProps()}><input {...getInputProps()} /></div>;
}
