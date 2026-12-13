//go:build !badlinkname

package http

// extendedConnectServerAvailable is false: without the badlinkname build flag
// the stdlib HTTP/2 server variable that gates the SETTINGS announcement is
// out of reach, so a server built this way never advertises extended CONNECT.
const extendedConnectServerAvailable = false
