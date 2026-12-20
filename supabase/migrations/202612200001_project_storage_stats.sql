begin;
create or replace function public.project_storage_stats()
returns jsonb
language plpgsql stable security definer
set search_path = ''
as $$
declare result jsonb;
begin
  if not public.is_admin() then
    raise exception 'Forbidden' using errcode = '42501';
  end if;
  select jsonb_build_object(
    'photos', count(*) filter (where o.name not like '%/.emptyFolderPlaceholder'),
    'used_bytes', coalesce(sum(case when o.metadata->>'size' ~ '^[0-9]+$' then (o.metadata->>'size')::numeric else 0 end), 0),
    'unreferenced', count(*) filter (where o.name not like '%/.emptyFolderPlaceholder' and o.created_at < now() - interval '24 hours' and not exists (select 1 from public.ideas i where i.image_path = o.name) and not exists (select 1 from public.messages m where m.image_path = o.name))
  ) into result from storage.objects o where o.bucket_id = 'project-images';
  return result;
end;
$$;
revoke all on function public.project_storage_stats() from public, anon, authenticated;
grant execute on function public.project_storage_stats() to authenticated;
commit;
