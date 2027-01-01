import { HeadContent, Link, Outlet, Scripts, createRootRoute } from '@tanstack/react-router'

export const Route = createRootRoute({
  component: () => (
    <html lang="en">
      <head>
        <HeadContent />
      </head>
      <body>
        <nav>
          <Link to="/">Timetable</Link> <Link to="/profile">Profile</Link>
        </nav>
        <Outlet />
        <Scripts />
      </body>
    </html>
  ),
})
