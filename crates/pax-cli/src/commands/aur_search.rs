use anyhow::Result;
use owo_colors::OwoColorize;
use pax_core::settings::AurSource;

pub fn run(source: AurSource, query: &str) -> Result<()> {
    let results = pax_aur::aur_search(source, query)?;

    if results.is_empty() {
        println!("no results found");
        return Ok(());
    }

    for pkg in &results {
        print!(
            "{}/{} {}",
            source.name().magenta(),
            pkg.name.bold(),
            pkg.version.green()
        );
        if pkg.out_of_date.is_some() {
            print!(" {}", "[out-of-date]".red());
        }
        println!(
            " (+{} {})",
            pkg.num_votes,
            format!("{:.2}", pkg.popularity).dimmed()
        );
        if let Some(ref desc) = pkg.description {
            println!("    {desc}");
        }
    }

    Ok(())
}
