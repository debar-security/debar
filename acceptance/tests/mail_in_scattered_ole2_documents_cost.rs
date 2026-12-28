#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use scattered_ole2_document::{Drawn, Layout, Order, document_of_one_stream};
use work_cost::{ScannedWhole, each_whole_scan_costs_what_it_is_charged};

#[path = "builders/scattered_ole2_document.rs"]
mod scattered_ole2_document;
#[path = "builders/work_cost.rs"]
#[allow(dead_code)]
mod work_cost;

const FILE_TYPES: &str = "\
0:0:46726f6d3a20:Mail:CL_TYPE_ANY:CL_TYPE_MAIL
0:0:d0cf11e0a1b11ae1:OLE2 container:CL_TYPE_ANY:CL_TYPE_MSOLE2
";
const BYTES_OF_MAIL: usize = 16 * 1024;
const DEPTHS: [usize; 6] = [1, 2, 3, 5, 8, 14];
const ORDERS: [Order; 4] = [
    Order::InLine,
    Order::Backwards,
    Order::RunsOf(8),
    Order::Scattered,
];
const LITTLE_ROOMS: [u64; 6] = [2_048, 4_096, 8_192, 12_288, 20_480, 40_000];
const DRAWN_DOCUMENTS: u64 = 60;
const IN_SMALL_SECTORS: Layout = Layout {
    sector_shift: 9,
    mini_sector_shift: 6,
    is_in_small_sectors: true,
    order: Order::Scattered,
};
const IN_LARGE_SECTORS: Layout = Layout {
    is_in_small_sectors: false,
    ..IN_SMALL_SECTORS
};
const ENCODED_BLOCKS: Mail = Mail {
    named: "encoded blocks",
    headers: "\n",
    repeated: "begin 644 a\n#86)C\n`\nend\n",
};
const MAILS: [Mail; 7] = [
    ENCODED_BLOCKS,
    Mail {
        named: "small parts",
        headers: "Content-Type: multipart/mixed; boundary=b\n\n",
        repeated: "--b\nContent-Transfer-Encoding: base64\n\nQUJDREVGR0g=\n",
    },
    Mail {
        named: "attached messages",
        headers: "Content-Type: multipart/mixed; boundary=b\n\n",
        repeated: "--b\nContent-Type: message/rfc822\n\nFrom: a\n\nw\n",
    },
    Mail {
        named: "empty lines",
        headers: "\n",
        repeated: "\n",
    },
    Mail {
        named: "lines of text",
        headers: "\n",
        repeated: "An ordinary line of words of a message.\n",
    },
    Mail {
        named: "one long header",
        headers: "X-Long: a",
        repeated: "\n and one more folded line",
    },
    Mail {
        named: "a quoted-printable body",
        headers: "Content-Transfer-Encoding: quoted-printable\n\n",
        repeated: "words=20and=3D more=\n",
    },
];

#[derive(Clone, Copy)]
struct Mail {
    named: &'static str,
    headers: &'static str,
    repeated: &'static str,
}

impl Mail {
    fn of_about(self, bytes: usize) -> Vec<u8> {
        [
            "From: a@b.c\nSubject: s\nMIME-Version: 1.0\n",
            self.headers,
            &self.repeated.repeat(bytes / self.repeated.len()),
        ]
        .concat()
        .into_bytes()
    }
}

fn mail_in_documents(mail: Mail, layouts: Vec<Layout>, room: Option<u64>) -> ScannedWhole {
    ScannedWhole {
        named: format!("{} within {room:?} bytes in {layouts:?}", mail.named),
        room_for_container_reading: room,
        bytes: Box::new(move || {
            let mut drawn = Drawn::from(1);
            layouts
                .iter()
                .fold(mail.of_about(BYTES_OF_MAIL), |inside, layout| {
                    document_of_one_stream(&inside, *layout, &mut drawn)
                })
        }),
    }
}

fn alike_at_every_depth() -> Vec<ScannedWhole> {
    let mut scanned = Vec::new();
    for order in ORDERS {
        for depth in DEPTHS {
            for layout in [IN_SMALL_SECTORS, IN_LARGE_SECTORS] {
                let layouts = vec![Layout { order, ..layout }; depth];
                scanned.push(mail_in_documents(ENCODED_BLOCKS, layouts, None));
            }
        }
    }
    scanned
}

fn in_little_room() -> Vec<ScannedWhole> {
    let mut scanned = Vec::new();
    for room in LITTLE_ROOMS {
        for order in [Order::Backwards, Order::Scattered] {
            for layout in [IN_SMALL_SECTORS, IN_LARGE_SECTORS] {
                let layouts = vec![Layout { order, ..layout }];
                scanned.push(mail_in_documents(ENCODED_BLOCKS, layouts, Some(room)));
            }
        }
    }
    scanned
}

fn drawn_layout(drawn: &mut Drawn) -> Layout {
    Layout {
        sector_shift: drawn.one_of(&[7, 8, 9, 9, 9, 12]),
        mini_sector_shift: drawn.one_of(&[4, 6, 6, 6, 7]),
        is_in_small_sectors: drawn.below(3) > 0,
        order: drawn.one_of(&ORDERS),
    }
}

fn drawn_documents() -> Vec<ScannedWhole> {
    (1..=DRAWN_DOCUMENTS)
        .map(|seed| {
            let drawn = &mut Drawn::from(seed);
            let mail = drawn.one_of(&MAILS);
            let depth = drawn.one_of(&DEPTHS);
            let layouts = (0..depth).map(|_| drawn_layout(drawn)).collect();
            let room = (drawn.below(2) == 0).then(|| drawn.one_of(&LITTLE_ROOMS));
            mail_in_documents(mail, layouts, room)
        })
        .collect()
}

#[test]
fn mail_in_ole2_documents_costs_what_it_is_charged_in_every_order_depth_and_room() {
    each_whole_scan_costs_what_it_is_charged(
        "mail-in-scattered-ole2-documents-cost",
        FILE_TYPES,
        &[alike_at_every_depth(), in_little_room(), drawn_documents()]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>(),
    );
}
