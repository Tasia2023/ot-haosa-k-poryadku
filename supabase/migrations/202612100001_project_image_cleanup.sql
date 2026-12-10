begin;

create or replace function public.can_remove_project_image(object_name text)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select (select auth.uid()) is not null
    and (
      public.is_admin()
      or (
        public.is_member()
        and split_part(object_name, '/', 1) = (select auth.uid())::text
      )
    )
    and not exists (select 1 from public.ideas where image_path = object_name)
    and not exists (select 1 from public.messages where image_path = object_name);
$$;

revoke all on function public.can_remove_project_image(text) from public;
revoke all on function public.can_remove_project_image(text) from anon;
grant execute on function public.can_remove_project_image(text) to authenticated;

drop policy if exists "Admin can delete images" on storage.objects;
drop policy if exists "Remove unreferenced project images" on storage.objects;
create policy "Remove unreferenced project images"
on storage.objects for delete to authenticated
using (
  bucket_id = 'project-images'
  and (owner_id = (select auth.uid())::text or public.is_admin())
  and public.can_remove_project_image(name)
);

create or replace function public.check_project_image_reference()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  if new.image_path is null then
    return new;
  end if;
  if tg_op = 'UPDATE' then
    if old.image_path is not distinct from new.image_path then
      return new;
    end if;
  end if;
  if split_part(new.image_path, '/', 1) is distinct from new.author_id::text
    or not exists (
      select 1
      from storage.objects
      where bucket_id = 'project-images'
        and name = new.image_path
        and owner_id = new.author_id::text
    )
  then
    raise exception 'Invalid project image attachment' using errcode = '23514';
  end if;
  return new;
end;
$$;

revoke all on function public.check_project_image_reference() from public;
revoke all on function public.check_project_image_reference() from anon;
revoke all on function public.check_project_image_reference() from authenticated;

drop trigger if exists check_project_image_reference on public.ideas;
create trigger check_project_image_reference
before insert or update of image_path on public.ideas
for each row execute function public.check_project_image_reference();

drop trigger if exists check_project_image_reference on public.messages;
create trigger check_project_image_reference
before insert or update of image_path on public.messages
for each row execute function public.check_project_image_reference();

commit;
