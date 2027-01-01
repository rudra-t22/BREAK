import Database from 'better-sqlite3';
import { drizzle } from 'drizzle-orm/better-sqlite3';
import * as tables from './tables';

export const database = drizzle(new Database('pawsit.sqlite'), { schema: tables });
