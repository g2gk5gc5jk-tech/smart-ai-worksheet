-- TERRA 9.0 • Yalnız ayrıca sınaq layihəsində yoxladıqdan sonra tətbiq edin.
begin;
create schema terra9;
revoke all on schema terra9 from public, anon, authenticated;
create table terra9.director(uid uuid primary key references auth.users);
do $$
declare boss uuid;
begin
 select distinct user_id into strict boss from public.business_transactions;
 if boss is null or exists (select from public.business_transactions where user_id is null)
 or not exists(select from auth.users where id=boss and email_confirmed_at is not null and deleted_at is null)
 or (select count(distinct tablename) from pg_policies
 where schemaname='public' and tablename in ('workers','projects','timesheets','advances','payments','archives')
 and cmd='ALL' and 'authenticated'=any(roles)
 and qual=format('(auth.uid() = %L::uuid)',boss::text)
 and with_check=qual)<>6 then raise exception 'Direktor və giriş qaydaları uyğun gəlmir'; end if;
 insert into terra9.director values(boss);
end $$;
create table terra9.members(
 uid uuid primary key references auth.users on delete cascade,
 email text not null, job text not null check(job in ('accountant','manager','worker')),
 enabled boolean not null, worker uuid, sites uuid[] not null, rights jsonb not null);
create table terra9.history(
 seq bigint generated always as identity primary key, at_time timestamptz default now(),
 actor uuid, entity text, item text, old_data jsonb, new_data jsonb);
create table terra9.submissions(actor uuid, nonce uuid, primary key(actor,nonce));
create table terra9.requests(id uuid primary key default gen_random_uuid(),actor uuid, body jsonb, original jsonb, sent timestamptz default now());
create function public.terra9_owner() returns boolean language sql stable security definer set search_path='' as $$
select exists(select from terra9.director where uid=auth.uid())
$$;
revoke all on function public.terra9_owner() from public;
grant execute on function public.terra9_owner() to anon,authenticated;
create function terra9.log_change() returns trigger language plpgsql security definer set search_path='' as $$
declare a jsonb:=to_jsonb(old); b jsonb:=to_jsonb(new);
begin
 if tg_table_name='business_transactions' then
 a:=a #- '{payload,photos}'; b:=b #- '{payload,photos}';
 end if;
 insert into terra9.history(actor,entity,item,old_data,new_data)
 values(auth.uid(),tg_table_name,coalesce(b->>'id',a->>'id',b->>'uid',a->>'uid'),a,b);
 return null;
end $$;
do $$
declare t text;
begin
 foreach t in array array['workers','projects','timesheets','advances','payments','archives','business_transactions','business_tag_catalogs'] loop
 if to_regclass('public.'||t) is null and t='business_tag_catalogs' then continue; end if;
 execute format('revoke truncate,trigger,references on public.%I from public,anon,authenticated',t);
 execute format('alter table public.%I enable row level security',t);
 execute format('create policy terra9_gate on public.%I as restrictive for all to anon,authenticated using ((select public.terra9_owner())) with check ((select public.terra9_owner()))',t);
 if t not in ('archives','business_tag_catalogs') then
 execute format('create trigger terra9_audit after insert or update or delete on public.%I for each row execute function terra9.log_change()',t);
 end if;
 end loop;
end $$;
create trigger member_audit after insert or update or delete on terra9.members for each row execute function terra9.log_change();
create trigger request_audit after insert or delete on terra9.requests for each row execute function terra9.log_change();

create function terra9.apply_entry(u uuid, p jsonb, approved boolean, snapshot jsonb default null)
returns text language plpgsql set search_path='' as $$
declare
 m terra9.members; k text:=p->>'kind'; mode text; tbl text;
 d date:=(p->>'day')::date; site uuid:=(p->>'site')::uuid;
 w uuid:=(p->>'worker')::uuid; n numeric:=(p->>'num')::numeric;
 memo text:=left(p->>'memo',500); rid uuid:=(p->>'id')::uuid;
 boss uuid:=(select uid from terra9.director); before_row jsonb; rate numeric; doc jsonb;
begin
 select * into strict m from terra9.members where uid=u and enabled for share;
 mode:=m.rights->>k;
 if m.job='worker' or mode is null or mode not in ('add','own','today','approve')
 or k is null or k not in ('timesheets','advances','payments','expense','income')
 or (m.job='manager' and k not in ('timesheets','expense'))
 or d is null or n is null or n<=0 or n>999999999 or (k<>'timesheets' and n<>round(n,2))
 then raise exception 'Denied'; end if;
 if k<>'income' and (not exists(select from public.projects where id=site)
 or (m.job='manager' and not(site=any(m.sites)))) then raise exception 'Site'; end if;
 tbl:=case when k in ('expense','income') then 'business_transactions' else k end;
 if rid is null and (p->>'nonce') is not null then
 insert into terra9.submissions values(u,(p->>'nonce')::uuid);
 end if;
 if rid is not null then
 execute format('select to_jsonb(t) from public.%I t where id::text=$1 for update',tbl) into strict before_row using rid::text;
 if mode='add' or not exists(select from terra9.history where entity=tbl and item=rid::text and actor=u and old_data is null and new_data is not null)
 or (mode='today' and (select (at_time at time zone 'Asia/Baku')::date from terra9.history where entity=tbl and item=rid::text and old_data is null order by seq desc limit 1)<>(now() at time zone 'Asia/Baku')::date)
 or (tbl='business_transactions' and (before_row->>'user_id' is distinct from boss::text or before_row#>>'{payload,type}' is distinct from k))
 or (m.job='manager' and not coalesce(coalesce(before_row->>'project_id',before_row#>>'{payload,project_id}')::uuid=any(m.sites),false))
 or (select max(seq) from terra9.history where entity=tbl and item=rid::text) is distinct from (p->>'rev')::bigint
 then raise exception 'Changed'; end if;
 if approved and mode<>'approve' then raise exception 'Changed'; end if;
 if approved and (before_row #- '{payload,photos}') is distinct from snapshot then raise exception 'Changed'; end if;
 if mode='approve' and not approved then
 insert into terra9.requests(actor,body,original) values(u,p,before_row #- '{payload,photos}');
 return 'pending'; end if;
 end if;
 if tbl='business_transactions' then
 doc:=coalesce(before_row->'payload','{}')||jsonb_build_object('type',k,'amount',n,'date',d,'project_id',case when k='expense' then site end,'category',coalesce(nullif(left(p->>'category',80),''),'Digər'),'account','Əsas','notes',memo);
 if rid is null then insert into public.business_transactions(id,user_id,payload) values(gen_random_uuid(),boss,doc);
 else update public.business_transactions set payload=doc where id::text=rid::text and user_id=boss; end if;
 else
 select daily_rate into strict rate from public.workers where id=w and active is not false for update;
 if k='timesheets' then
 if n>3 or mod(n*8,1)<>0 or exists(select from public.timesheets where worker_id=w and work_date=d and id is distinct from rid) then raise exception 'Day'; end if;
 if rid is null then
 insert into public.timesheets(worker_id,project_id,work_date,work_days,work_hours,work_type,daily_rate)
 values(w,site,d,n,n*8,case n when 1 then 'gün' when 0.5 then 'yarım gün' else 'saat hesabı' end,coalesce(rate,0)) returning id into strict rid;
 else
 update public.timesheets set work_date=d,work_days=n,work_hours=n*8,project_id=site,
 work_type=case n when 1 then 'gün' when 0.5 then 'yarım gün' else 'saat hesabı' end
 where id=rid and worker_id=w;
 if not found then raise exception 'Worker'; end if;
 end if;
 select coalesce(nullif(daily_rate,0),rate,0) into strict rate from public.timesheets where id=rid;
 if exists(select from public.timesheets where id=rid and coalesce(amount,0)<>0 and amount<>round(n*rate,2)) then
 raise exception 'Tarif və məbləğ uyğun gəlmir';
 end if;
 elsif rid is null then
 execute format('insert into public.%I(worker_id,project_id,payment_date,amount,notes) values($1,$2,$3,$4,$5)',tbl) using w,site,d,n,memo;
 else
 execute format('update public.%I set project_id=$1,payment_date=$2,amount=$3,notes=$4 where id=$5 and worker_id=$6 returning id',tbl) into strict rid using site,d,n,memo,rid,w;
 end if;
 end if;
 return 'ok';
end $$;
create function public.terra9(op text, p jsonb default '{}') returns jsonb
language plpgsql security definer set search_path='' as $$
declare
 u uuid:=auth.uid(); boss uuid:=(select uid from terra9.director); who uuid; m terra9.members; q terra9.requests;
 a date; b date; result jsonb; staff boolean; own boolean;
begin
 if u is null then raise exception 'Denied'; end if;
 if op='access' then
 if u=boss then return '{"job":"director"}'; end if;
 select * into strict m from terra9.members where uid=u and enabled;
 return jsonb_build_object('job',m.job,'rights',m.rights);
 end if;
 if u=boss then
 if op='member' then
 select id into strict who from auth.users where lower(email)=lower(trim(p->>'email')) and email_confirmed_at is not null and deleted_at is null;
 if (p->>'uid' is not null and (p->>'uid')::uuid<>who) or who=boss or (p->>'job'='worker' and not exists(select from public.workers where id=(p->>'worker')::uuid))
 or jsonb_typeof(p->'rights') is distinct from 'object' then raise exception 'Member'; end if;
 insert into terra9.members values(who,lower(trim(p->>'email')),p->>'job',(p->>'enabled')::boolean,(p->>'worker')::uuid,array(select value::uuid from jsonb_array_elements_text(p->'sites')),p->'rights')
 on conflict(uid) do update set email=excluded.email,job=excluded.job,enabled=excluded.enabled,worker=excluded.worker,sites=excluded.sites,rights=excluded.rights;
 elsif op='disable' then update terra9.members set enabled=false where uid=(p->>'uid')::uuid;
 elsif op in ('accept','reject') then
 delete from terra9.requests where id=(p->>'id')::uuid returning * into strict q;
 if op='accept' then perform terra9.apply_entry(q.actor,q.body,true,q.original); end if;
 elsif op='panel' then
 return jsonb_build_object('members',(select jsonb_agg(t order by email) from terra9.members t),
 'requests',(select jsonb_agg(jsonb_build_object('id',id,'actor',actor,'body',body,'original',original) order by sent) from terra9.requests),
 'log',(select jsonb_agg(t order by seq desc) from (select seq,at_time,actor,entity,item,old_data,new_data from terra9.history order by seq desc limit 100)t));
 else raise exception 'Denied'; end if;
 return '"ok"';
 end if;
 select * into strict m from terra9.members where uid=u and enabled for share;
 staff:=m.job='accountant'; own:=m.job='worker';
 if op='save' then return to_jsonb(terra9.apply_entry(u,p,false)); end if;
 if op is distinct from 'list' then raise exception 'Denied'; end if;
 a:=(p->>'from')::date; b:=(p->>'to')::date;
 if a is null or b is null or b<a or b-a>365 then raise exception 'Date'; end if;
 with records as (
 select t.id,'timesheets' kind,t.project_id site,t.worker_id worker,t.work_date as day,coalesce(t.work_days,t.work_hours/8.0) num,
 case when (staff or own) and m.rights->>'salary'<>'off' then coalesce(nullif((to_jsonb(t)->>'amount')::numeric,0),round(coalesce(t.work_days,t.work_hours/8.0)*coalesce(nullif(t.daily_rate,0),w.daily_rate,0),2)) end earned,
 null::text memo,null::text category from public.timesheets t join public.workers w on w.id=t.worker_id
 union all select id,'payments',project_id,worker_id,payment_date,amount,null,case when staff then notes end,null from public.payments where staff or own
 union all select id,'advances',project_id,worker_id,payment_date,amount,null,case when staff then notes end,null from public.advances where staff or own
 union all select id::uuid,payload->>'type',(payload->>'project_id')::uuid,null,(payload->>'date')::date,(payload->>'amount')::numeric,null,payload->>'notes',payload->>'category' from public.business_transactions where user_id=boss and (staff or (not own and payload->>'type'='expense')) and payload->>'type' in ('expense','income')
 ), visible as (
 select r.*,h.rev,coalesce(h.mine,false) and not own as mine from records r
 left join lateral (select max(seq) rev,bool_or(actor=u and old_data is null) mine from terra9.history where entity=case when kind in ('expense','income') then 'business_transactions' else kind end and item=r.id::text) h on true
 where day between a and b and m.rights->>kind in ('view','add','own','today','approve')
 and (staff or (own and worker=m.worker) or (m.job='manager' and site=any(m.sites)))
 )
 select jsonb_build_object('rows',(select jsonb_agg(v order by day desc) from visible v),
 'sites',(select jsonb_agg(jsonb_build_object('id',id,'name',name) order by name) from public.projects where staff or (not own and id=any(m.sites)) or id in(select site from visible)),
 'workers',(select jsonb_agg(jsonb_build_object('id',id,'name',full_name,'role',to_jsonb(w)->>'specialty') order by full_name) from public.workers w where id in(select worker from visible) or (not own and active is not false and (m.rights->>'timesheets' in ('add','own','today','approve') or (staff and (m.rights->>'advances' in ('add','own','today','approve') or m.rights->>'payments' in ('add','own','today','approve')))))))
 into result;
 return result;
end $$;
revoke all on function public.terra9(text,jsonb) from public,anon;
grant execute on function public.terra9(text,jsonb) to authenticated;
create index on terra9.history(entity,item,seq);
notify pgrst,'reload schema';
commit;
