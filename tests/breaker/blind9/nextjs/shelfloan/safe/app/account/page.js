import { mustBeReader } from '#/lib/session.js';
import { rename } from '../actions/accounts.js';

export default async function Account() {
  const reader = await mustBeReader();
  return (
    <>
      <form action={rename}>
        <input name="display_name" defaultValue={reader.display_name} />
        <button>Save</button>
      </form>
      <form action="/api/avatar" method="post" encType="multipart/form-data">
        <input type="file" name="avatar" accept="image/*" />
        <button>Upload picture</button>
      </form>
    </>
  );
}
