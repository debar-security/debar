> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Daemon listeners

How a daemon listens and holds its connections: the sockets it makes or is passed, the time it waits on a client, how it closes, and what it learns of a client.

## A Unix Listener's Socket Has Exactly The Mode Asked For

- The socket made at the path has the permission bits given, whatever the process's file-creation mask.
- No connection is accepted before the socket has them.

## A Unix Socket Is Made Only In A Directory No Other User Could Rearrange

- The socket's directory, or any directory above it, owned by another user who is not the administrator is refused, naming it.
- Any directory above the socket's that other users may write without its sticky bit is refused, naming it.
- The socket's own directory that other users may write is refused, naming it, even with its sticky bit.
- A relative path is checked from the root, through the working directory's own ancestors.
- The socket is made, given its mode and checked for a listener through the directory as it was checked, never by its path again.
- A path with a link or a parent step in it is refused, naming it.

## A Unix Listener Replaces Only A Socket Nobody Listens On

- A socket left at the path by a listener that has gone is replaced.
- A socket something still listens on is refused, naming the path, and left as it is, even when its queue is full.
- Two listeners opened on one path at once never remove each other's socket: the second is refused while the first is open.
- Anything at the path that is not a socket is refused, naming the path, and left as it is.

## A TCP Listener Listens Again At Once On The Port A Closed One Used

- A listener opened on a port whose last listener closed with connections still ending opens without waiting for them.

## A TCP Listener Listens Only On The Address It Names

- A listener on an IPv6 address takes no IPv4 connection, so an IPv4 listener can share its port.

## A Listener Passed In By The Service Manager Is Used As It Is

- The listeners the service manager passed to this process are taken in the order it passed them, and accept connections as they were made.
- Listeners passed to another process are not taken.
- A passed descriptor that is not a listening stream socket is refused, naming its number, and left as it is; every passed listener is closed.
- The passed listeners are taken once; asking again takes none.
- Passed listeners asked for after Debar has made a socket of its own are refused.
- Passed listeners asked for again after they were refused are refused again, never answered with none.
- A passed listener set not to block still waits for its next connection.

## A Wait For A Client Ends At Its Deadline

- A read with no byte arriving ends at its deadline as a passed deadline, not before it.
- Bytes already waiting are taken even when the deadline has passed.
- A reply the client does not take ends at its deadline as a passed deadline.
- A reply the client takes too slowly ends at its deadline, however much of it was sent.
- A reply to a client that has gone ends as the client gone.

## A Reply Sent Before The Request Ends Reaches A Client That Stops Sending Within The Discard Bounds

- A graceful close ends the daemon's sending, then reads and discards what the client still sends until the client ends its sending.
- A client that ends its sending within the bounds reads the whole reply.
- A client still sending past the discard bytes is closed once they are read.
- A client that neither sends nor ends its sending is closed at the discard time.
- A client still sending is closed at the discard time, however few bytes it has sent.

## A Client Is Known By Its Address, Or By Its User, Group And Process

- A network client is known by its address and port.
- A local client is known by the user, group and process that connected.

## A Descriptor Is Received With Exactly One Byte, And No Other Descriptor Sent Is Kept Open

- One byte carrying one descriptor gives that descriptor, open on what the client opened.
- One byte carrying no descriptor is refused.
- One byte carrying several descriptors is refused, and every one of them is closed.
- A descriptor asked for on a network connection is refused.

## A Descriptor Is Sent Only To A Socket This User Or The Administrator Answers

- A client connecting to send descriptors learns which user answered before it sends anything.
- A socket answered by any other user is refused, naming that user, and nothing is sent to it.
