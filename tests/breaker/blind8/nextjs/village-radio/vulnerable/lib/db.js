import { MongoClient, ObjectId } from 'mongodb'

const client = global._radioMongo ?? (global._radioMongo = new MongoClient(process.env.MONGODB_URI))

export const db = client.db('radio')

export function toId(value) {
  return ObjectId.isValid(value) ? new ObjectId(String(value)) : null
}
