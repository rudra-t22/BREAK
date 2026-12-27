export async function POST(request: Request) {
  const { title } = await request.json();
  const pdf = await renderReport(title);
  await s3.send(new PutObjectCommand({ Bucket: BUCKET, Key: `${crypto.randomUUID()}.pdf`, Body: pdf }));
  await s3.send(new PutObjectCommand({ Bucket: BUCKET, Key: "latest.json", Body: JSON.stringify({ title }) }));
}
