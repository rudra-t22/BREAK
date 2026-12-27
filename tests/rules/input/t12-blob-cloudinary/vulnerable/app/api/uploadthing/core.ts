const f = createUploadthing();

export const router = {
  anything: f({ blob: { maxFileSize: "1GB" } }).onUploadComplete(() => {}),
};
