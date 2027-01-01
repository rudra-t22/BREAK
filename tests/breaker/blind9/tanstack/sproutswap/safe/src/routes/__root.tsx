import { HeadContent, Link, Outlet, Scripts, createRootRoute } from '@tanstack/react-router'

export const Route = createRootRoute({ component: Shell })

function Shell() {
  return (
    <html lang="en">
      <head>
        <HeadContent />
      </head>
      <body>
        <header>
          <Link to="/">SproutSwap</Link> <Link to="/sell">Sell</Link>
        </header>
        <Outlet />
        <Scripts />
      </body>
    </html>
  )
}
