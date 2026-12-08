// Fake fiel (subconjunto) del cliente supabase-js, respaldado por PostgreSQL real
// embebido (PGlite, Postgres 17 compilado a WASM). Ejecuta el schema.sql del repo
// tal cual (tablas, CHECKs, índices únicos, función log_audit y triggers append-only).
// Solo implementa los métodos del query builder que usa packages/api/src.
import { PGlite } from '@electric-sql/pglite';
import { uuid_ossp } from '@electric-sql/pglite/contrib/uuid_ossp';
import fs from 'node:fs';

export async function createDb(schemaPaths = []) {
  const db = new PGlite({ extensions: { uuid_ossp } });
  for (const p of schemaPaths) await db.exec(fs.readFileSync(p, 'utf8'));
  return db;
}

function colExpr(col) {
  const m = /^([a-z_]+)->>([a-z_]+)$/.exec(col);
  if (m) return { sql: `(${m[1]}->>'${m[2]}')`, text: true };
  if (!/^[a-z_]+$/.test(col)) throw new Error(`fake-supabase: unsupported column ${col}`);
  return { sql: `"${col}"`, text: false };
}

function norm(v) {
  if (v instanceof Date) return v.toISOString();
  return v;
}
function normRow(r) {
  const o = {};
  for (const [k, v] of Object.entries(r)) o[k] = norm(v);
  return o;
}
function param(v) {
  if (v !== null && typeof v === 'object' && !(v instanceof Date)) return JSON.stringify(v);
  return v;
}

class Query {
  constructor(db, table) {
    this.db = db; this.table = table; this.op = 'select'; this.cols = '*';
    this.filters = []; this.params = []; this.orders = []; this.lim = null; this.mode = 'many';
    this.values = null; this.returning = false;
  }
  p(v) { this.params.push(param(v)); return `$${this.params.length}`; }
  select(cols = '*') {
    if (this.op === 'select') this.cols = cols; else this.returning = cols;
    return this;
  }
  insert(values) { this.op = 'insert'; this.values = values; return this; }
  update(values) { this.op = 'update'; this.values = values; return this; }
  delete() { this.op = 'delete'; return this; }
  eq(col, val) {
    const c = colExpr(col);
    this.filters.push(`${c.sql} = ${this.p(c.text ? String(val) : val)}`); return this;
  }
  is(col, val) {
    if (val !== null) throw new Error('fake-supabase: is() only supports null');
    this.filters.push(`${colExpr(col).sql} IS NULL`); return this;
  }
  in(col, vals) { this.filters.push(`${colExpr(col).sql} = ANY(${this.p(vals)})`); return this; }
  lt(col, val) {
    const c = colExpr(col);
    this.filters.push(`${c.sql} < ${this.p(c.text ? String(val) : val)}`);
    return this;
  }
  or(expr) {
    const parts = expr.split(',').map((term) => {
      const [col, op, ...rest] = term.split('.');
      const val = rest.join('.');
      if (op === 'is' && val === 'null') return `${colExpr(col).sql} IS NULL`;
      if (op === 'eq') return `${colExpr(col).sql}::text = ${this.p(val)}`;
      throw new Error(`fake-supabase: unsupported or() term ${term}`);
    });
    this.filters.push(`(${parts.join(' OR ')})`); return this;
  }
  order(col, opts = {}) { this.orders.push(`${colExpr(col).sql} ${opts.ascending === false ? 'DESC' : 'ASC'}`); return this; }
  limit(n) { this.lim = n; return this; }
  single() { this.mode = 'single'; return this; }
  maybeSingle() { this.mode = 'maybe'; return this; }
  build() {
    const where = this.filters.length ? ` WHERE ${this.filters.join(' AND ')}` : '';
    if (this.op === 'select') {
      let sql = `SELECT ${this.cols} FROM "${this.table}"${where}`;
      if (this.orders.length) sql += ` ORDER BY ${this.orders.join(', ')}`;
      if (this.lim != null) sql += ` LIMIT ${Number(this.lim)}`;
      return sql;
    }
    const ret = this.returning ? ` RETURNING ${this.returning}` : '';
    if (this.op === 'insert') {
      const rows = Array.isArray(this.values) ? this.values : [this.values];
      const cols = Object.keys(rows[0]);
      const vals = rows.map((r) => `(${cols.map((c) => this.p(r[c])).join(', ')})`).join(', ');
      return `INSERT INTO "${this.table}" (${cols.map((c) => `"${c}"`).join(', ')}) VALUES ${vals}${ret}`;
    }
    if (this.op === 'update') {
      const sets = Object.entries(this.values).map(([k, v]) => `"${k}" = ${this.p(v)}`);
      // los filtros ya consumieron parámetros; reordenar: construir sets primero
      return { sets, where, ret };
    }
    if (this.op === 'delete') return `DELETE FROM "${this.table}"${where}${ret}`;
  }
  async exec() {
    try {
      let sql;
      if (this.op === 'update') {
        // Reconstruir con parámetros en orden correcto
        const filterParams = this.params.slice();
        this.params = [];
        const sets = Object.entries(this.values).map(([k, v]) => `"${k}" = ${this.p(v)}`);
        const offset = this.params.length;
        const where = this.filters.length
          ? ' WHERE ' + this.filters.join(' AND ').replace(/\$(\d+)/g, (_, n) => `$${Number(n) + offset}`)
          : '';
        this.params.push(...filterParams);
        sql = `UPDATE "${this.table}" SET ${sets.join(', ')}${where}${this.returning ? ` RETURNING ${this.returning}` : ''}`;
      } else {
        sql = this.build();
      }
      const res = await this.db.query(sql, this.params);
      const rows = (res.rows ?? []).map(normRow);
      if (this.op !== 'select' && !this.returning) return { data: null, error: null };
      if (this.mode === 'single') {
        if (rows.length !== 1) return { data: null, error: { code: 'PGRST116', message: `JSON object requested, multiple (or no) rows returned (${rows.length})` } };
        return { data: rows[0], error: null };
      }
      if (this.mode === 'maybe') {
        if (rows.length > 1) return { data: null, error: { code: 'PGRST116', message: 'multiple rows' } };
        return { data: rows[0] ?? null, error: null };
      }
      return { data: rows, error: null };
    } catch (e) {
      return { data: null, error: { code: e.code ?? 'XX000', message: e.message } };
    }
  }
  then(resolve, reject) { return this.exec().then(resolve, reject); }
}

export function createFakeSupabase(db) {
  return {
    from: (table) => new Query(db, table),
    async rpc(name, args) {
      try {
        const keys = Object.keys(args);
        const vals = keys.map((k) => param(args[k]));
        const sql = `SELECT ${name}(${keys.map((k, i) => `${k} => $${i + 1}`).join(', ')})`;
        await db.query(sql, vals);
        return { data: null, error: null };
      } catch (e) {
        return { data: null, error: { code: e.code ?? 'XX000', message: e.message } };
      }
    },
  };
}
