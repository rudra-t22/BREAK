import { S3Client } from "@aws-sdk/client-s3";

export const s3 = new S3Client({
  region: "us-east-1",
  credentials: { accessKeyId: "AKIAFAKEFAKE1234", secretAccessKey: "FAKEfake0123456789/FAKEfake+0123" },
});
