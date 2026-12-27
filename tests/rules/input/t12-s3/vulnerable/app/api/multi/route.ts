import { Upload } from "@aws-sdk/lib-storage";

export async function POST(request: Request) {
  const file = (await request.formData()).get("video") as File;
  const upload = new Upload({
    client: s3,
    params: { Bucket: BUCKET, Key: file.name, Body: file.stream() },
  });
  await upload.done();
}
