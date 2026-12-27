const f = createUploadthing();

export const router = {
  image: f({ image: { maxFileSize: "4MB" } }).onUploadComplete(() => {}),
};
