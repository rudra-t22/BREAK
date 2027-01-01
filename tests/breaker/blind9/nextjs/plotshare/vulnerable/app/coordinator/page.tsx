import { serviceDb } from '@/utils/supabase/service';
import { memberOrLogin } from '@/utils/member';

export default async function CoordinatorBoard() {
  await memberOrLogin();
  const { data: members } = await serviceDb()
    .from('members')
    .select('id, display_name, phone, role')
    .order('display_name');

  return (
    <table>
      <tbody>
        {members?.map((m) => (
          <tr key={m.id}>
            <td>{m.display_name}</td>
            <td>{m.phone}</td>
            <td>{m.role}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
