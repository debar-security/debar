> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Switching to a newer image

What a running scanner, the library and every program built on it, does when a newer image is published at the path it opened its image from.

## A Running Scanner Takes A Newly Published Image Without Restarting

- It checks the image path between scans, at most once each `image.check-interval`, 5 s by default, and at once when asked to check now.
- A newer image is one whose file at the image path is not the file the current image was opened from.
- A scan started after the switch uses the newer image.
- An image copied before it is mapped is compared by the file it was copied from, so it is not copied again while that file is unchanged.
- A check that finds the file the current image was opened from at the image path again, before or after opening what it found there, keeps the current image and holds no second one.
- An image published after the name of the file the current one was copied from was removed is still noticed.
- The image path names the folder it named when the image was first opened, whatever the working directory becomes.

## Every Result Names The One Image Its Scan Used

- A scan that took its image before a switch finishes on that image.
- While images are published and taken, each result names one image and holds the detections that image gives the file.

## A Scan Takes Its Image Only Once It Holds The File It Scans

- A scan of a stream takes the image current once it holds the whole stream, in every folder, so a sender however slow or stalled holds no image while it sends.
- A scan holds its image only while it scans the file it holds.

## A Scanner Holds At Most Two Images

- While a scan holds the older of two images, a newer one is not opened.
- Once those scans end, the next check takes the newest image published.
- While a newer image waits for those scans, or a check waits on the filesystem of the image path, the scanner says which and for how long.

## A Newer Image That Will Not Open Leaves The Current One In Use

- The refusal is reported, naming the image path.
- A file at the image path that is not a regular file, such as a named pipe with no writer, is refused before it is opened.
- The refusal reported is the latest check's, however many checks run at once: a check that takes a newer image, or finds the current image at the image path again, clears it, and a check that finds no file there leaves it.
- Scans go on with the current image.
- The next check tries again.

## A Running Scanner Never Takes An Image Whose Databases Are Older Than Those Of The Image It Holds

- An image at the image path recording any database at a lower version than the image in use records it is refused, naming the image path, the database and both versions, as a newer image that will not open is refused.
- An image at the image path that records no version of a database the image in use records at one is refused, naming the image path and that database, the same way.
- An image recording every database the image in use records at the same or a higher version is taken, whatever databases it adds.
