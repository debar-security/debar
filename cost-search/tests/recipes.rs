#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use cost_search::moves::changed;
use cost_search::random_choices::RandomChoices;
use cost_search::recipe::{Code, NumberForm, Numbering, Piece, Recipe, Times, TooLarge};
use cost_search::recipe_json::{recipe_from_json, recipe_to_json};
use cost_search::smallest_recipe::smallest;

const MOST_BYTES: usize = 1 << 20;

fn literal(text: &str) -> Piece {
    Piece::Literal(text.as_bytes().to_vec())
}

fn file_of(recipe: &Recipe, scale: u32) -> Vec<u8> {
    let built = recipe.built(scale, MOST_BYTES).unwrap();
    recipe.assembly.file(&built.parts)
}

fn numbered() -> Piece {
    Piece::Number(Numbering {
        written_as: NumberForm::Decimal,
        first: 1,
        step: 1,
    })
}

#[test]
fn a_scaled_repeat_numbers_each_copy_and_grows_with_the_scale() {
    let recipe = Recipe::of_one_file(vec![
        literal("start "),
        Piece::Repeated {
            body: vec![literal("item"), numbered(), literal(";")],
            times: Times::Scaled(1),
        },
    ]);

    assert_eq!(file_of(&recipe, 3), b"start item1;item2;item3;");
    assert_eq!(file_of(&recipe, 1), b"start item1;");
}

#[test]
fn a_nest_opens_as_often_as_it_closes() {
    let recipe = Recipe::of_one_file(vec![Piece::Nested {
        open: vec![literal("[")],
        core: vec![literal("x")],
        close: vec![literal("]")],
        times: Times::Scaled(2),
    }]);

    assert_eq!(file_of(&recipe, 2), b"[[[[x]]]]");
}

#[test]
fn a_repeat_inside_a_scaled_repeat_does_not_make_the_file_a_square() {
    let inner = Piece::Repeated {
        body: vec![literal("a")],
        times: Times::Scaled(1),
    };
    let recipe = Recipe::of_one_file(vec![Piece::Repeated {
        body: vec![inner],
        times: Times::Scaled(1),
    }]);

    assert_eq!(file_of(&recipe, 500).len(), 500);
}

#[test]
fn a_file_larger_than_allowed_is_refused_before_it_is_written() {
    let recipe = Recipe::of_one_file(vec![Piece::Repeated {
        body: vec![literal("0123456789")],
        times: Times::Scaled(1),
    }]);

    assert_eq!(recipe.built(1000, 100), Err(TooLarge));
}

#[test]
fn every_recipe_the_moves_make_reads_back_from_its_json() {
    let seed = Recipe::of_one_file(vec![
        literal("<a href=\"one\">first</a>\r\n\\\0\u{7f}é\n"),
        Piece::Coded {
            code: Code::Zlib,
            body: vec![literal("(some 12 words) in a stream")],
        },
    ]);
    let mut random = RandomChoices::from_seed(3);
    let mut recipe = seed.clone();
    for _ in 0..400 {
        recipe = changed(&recipe, &seed, &mut random);
        assert_eq!(
            recipe_from_json(&recipe_to_json(&recipe)).as_ref(),
            Ok(&recipe)
        );
        if recipe.built(2, MOST_BYTES).is_err() || recipe_to_json(&recipe).to_string().len() > 5000
        {
            recipe = seed.clone();
        }
    }
}

#[test]
fn shrinking_keeps_only_what_the_cost_needs() {
    let recipe = Recipe::of_one_file(vec![
        literal("a header nothing needs\n"),
        Piece::Repeated {
            body: vec![literal("before ab after"), numbered()],
            times: Times::Scaled(8),
        },
        Piece::Nested {
            open: vec![literal("(")],
            core: vec![literal("middle")],
            close: vec![literal(")")],
            times: Times::Fixed(4),
        },
    ]);

    let shrunk = smallest(recipe, |candidate| {
        file_of(candidate, 16)
            .windows(2)
            .filter(|pair| *pair == b"ab")
            .count()
            >= 16
    });

    assert_eq!(
        shrunk,
        Recipe::of_one_file(vec![Piece::Repeated {
            body: vec![literal("ab")],
            times: Times::Scaled(1),
        }])
    );
}
