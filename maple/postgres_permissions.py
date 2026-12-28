"""Checks shared by trusted PostgreSQL transaction stores."""


async def require_transaction_role(connection,*,schema,tables,updates,deletes,sequences):
    """Check direct table, column and sequence grants for a non-owner role."""
    role=await connection.fetchrow('''
        SELECT has_schema_privilege(current_user,n.oid,'USAGE') AS usage,
               has_schema_privilege(current_user,n.oid,'CREATE') AS create,
               has_database_privilege(current_user,d.oid,'CREATE') AS database_create,
               pg_has_role(current_user,n.nspowner,'MEMBER') AS owns_schema,
               pg_has_role(current_user,d.datdba,'MEMBER') AS owns_database,
               r.rolsuper,r.rolbypassrls,r.rolcreaterole,r.rolcreatedb,r.rolreplication
        FROM pg_catalog.pg_namespace n
        JOIN pg_catalog.pg_roles r ON r.rolname=current_user
        JOIN pg_catalog.pg_database d ON d.datname=current_database()
        WHERE n.nspname=$1
    ''',schema)
    if (role is None or not role['usage'] or any(role[key] for key in
            ('create','database_create','owns_schema','owns_database','rolsuper','rolbypassrls','rolcreaterole',
             'rolcreatedb','rolreplication'))):
        raise ValueError('A restricted PostgreSQL transaction role is required')
    rows=await connection.fetch('''
        SELECT c.oid,c.relname,c.relkind::text AS relkind,pg_has_role(current_user,c.relowner,'MEMBER') AS owns,
               has_table_privilege(current_user,c.oid,'SELECT') AS can_select,
               has_table_privilege(current_user,c.oid,'INSERT') AS can_insert,
               has_table_privilege(current_user,c.oid,'UPDATE') AS update_all,
               has_any_column_privilege(current_user,c.oid,'UPDATE') AS update_any,
               has_table_privilege(current_user,c.oid,'DELETE') AS can_delete,
               has_table_privilege(current_user,c.oid,'TRUNCATE') AS can_truncate,
               has_table_privilege(current_user,c.oid,'TRIGGER') AS can_trigger
        FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
        WHERE n.nspname=$1 AND c.relname=ANY($2::text[])
    ''',schema,sorted(tables))
    if {row['relname'] for row in rows}!=tables:
        raise ValueError('PostgreSQL transaction schema is incomplete')
    for row in rows:
        name=row['relname']
        if (row['relkind']!='r' or row['owns'] or not row['can_select'] or not row['can_insert']
                or row['update_all'] or row['can_truncate'] or row['can_trigger']
                or row['can_delete']!=(name in deletes) or (name not in updates and row['update_any'])):
            raise ValueError(f'PostgreSQL transaction role has invalid privileges for {name}')
        if name in updates:
            columns=await connection.fetch('''
                SELECT a.attname,has_column_privilege(current_user,$1::oid,a.attnum,'UPDATE') AS can_update
                FROM pg_catalog.pg_attribute a
                WHERE a.attrelid=$1::oid AND a.attnum>0 AND NOT a.attisdropped
            ''',row['oid'])
            if {column['attname'] for column in columns if column['can_update']}!=updates[name]:
                raise ValueError('PostgreSQL transaction role has invalid update privileges')
    rows=await connection.fetch('''
        SELECT c.relname,c.relkind::text AS relkind,pg_has_role(current_user,c.relowner,'MEMBER') AS owns,
               has_sequence_privilege(current_user,c.oid,'USAGE') AS usage,
               has_sequence_privilege(current_user,c.oid,'UPDATE') AS can_update
        FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
        WHERE n.nspname=$1 AND c.relname=ANY($2::text[])
    ''',schema,sorted(sequences))
    if ({row['relname'] for row in rows}!=sequences or any(
            row['relkind']!='S' or row['owns'] or not row['usage'] or row['can_update'] for row in rows)):
        raise ValueError('PostgreSQL transaction role has invalid sequence privileges')
    await reject_direct_audit_writes(connection)


async def reject_direct_audit_writes(connection):
    """Refuse direct grants to an audit schema in this database.

    This does not prove that other databases, roles or privileged functions are
    inaccessible; deployment must enforce those boundaries separately.
    """
    can_write=await connection.fetchval('''
        SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_namespace n
          WHERE n.nspname='maple_checkbox_audit' AND
          (has_schema_privilege(current_user,n.oid,'CREATE') OR
           pg_has_role(current_user,n.nspowner,'MEMBER') OR EXISTS (
            SELECT 1 FROM pg_catalog.pg_class c WHERE c.relnamespace=n.oid
              AND c.relkind IN ('r','p','v','m','f') AND
              (has_any_column_privilege(current_user,c.oid,'INSERT') OR
               has_any_column_privilege(current_user,c.oid,'UPDATE') OR
               has_table_privilege(current_user,c.oid,'DELETE') OR
               has_table_privilege(current_user,c.oid,'TRUNCATE') OR
               has_table_privilege(current_user,c.oid,'TRIGGER') OR
               pg_has_role(current_user,c.relowner,'MEMBER')))))
    ''')
    if can_write: raise ValueError('Transaction role must not directly write the CheckBox audit store')
