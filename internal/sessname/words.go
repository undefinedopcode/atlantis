package sessname

// Curated word lists for session names.
//
// Rules (enforced by words_test.go):
//   - lowercase a–z only, 3–6 letters, so names are quick to type
//   - no duplicates, and no word appears in both lists
//   - pleasant, unambiguous, easy to spell; no near-homophones
//     (e.g. quiet/quite) and nothing unflattering

var adjectives = []string{
	"able", "agile", "airy", "alert", "amber", "ample", "astral", "azure",
	"balmy", "bold", "bouncy", "brave", "breezy", "bright", "brisk", "bubbly",
	"busy", "calm", "candid", "cheery", "chill", "chirpy", "chunky", "civil",
	"clever", "comfy", "cool", "coral", "cosmic", "cozy", "crisp", "curly",
	"dandy", "dapper", "daring", "deft", "dreamy", "dusky", "dusty", "eager",
	"early", "easy", "elated", "elfin", "epic", "fabled", "fair", "fancy",
	"fast", "feisty", "fiery", "fine", "firm", "fleet", "fluffy", "fond",
	"frank", "free", "fresh", "frosty", "funky", "fuzzy", "gentle", "giddy",
	"glad", "glossy", "golden", "grand", "great", "gusty", "happy", "hardy",
	"hearty", "hidden", "honest", "humble", "hushed", "icy", "ideal", "ivory",
	"jade", "jaunty", "jazzy", "jolly", "jovial", "joyful", "jumpy", "keen",
	"kind", "kindly", "lanky", "lilac", "lively", "lofty", "loyal", "lucid",
	"lucky", "lunar", "mellow", "merry", "mighty", "mild", "misty", "modest",
	"mossy", "mystic", "neat", "nifty", "nimble", "noble", "novel", "oaken",
	"olive", "peachy", "peppy", "perky", "placid", "plucky", "poised", "polite",
	"pretty", "proud", "quick", "quiet", "quirky", "rapid", "ready", "regal",
	"rosy", "royal", "ruby", "rugged", "rustic", "rusty", "sage", "salty",
	"sandy", "savvy", "serene", "sharp", "shiny", "shy", "silent", "silky",
	"silly", "silver", "sleek", "sly", "smart", "smooth", "snappy", "snowy",
	"snug", "solar", "solid", "sonic", "sparky", "speedy", "spicy", "spry",
	"spunky", "starry", "steady", "stoic", "stormy", "sturdy", "sunny", "super",
	"sweet", "swift", "teal", "tender", "tidy", "tiny", "true", "trusty",
	"umber", "upbeat", "urban", "vast", "velvet", "vital", "vivid", "warm",
	"wary", "wavy", "wild", "windy", "wise", "witty", "woolly", "zany",
	"zen", "zesty", "zippy",
}

var animals = []string{
	"ape", "badger", "bat", "bear", "beaver", "bison", "boar", "bobcat",
	"camel", "carp", "cat", "cobra", "colt", "condor", "corgi", "cougar",
	"crab", "crane", "crow", "deer", "dingo", "dodo", "dog", "dove",
	"drake", "duck", "eagle", "egret", "elk", "emu", "falcon", "ferret",
	"finch", "fox", "frog", "gecko", "gibbon", "gnu", "goat", "goose",
	"gopher", "hare", "hawk", "heron", "hippo", "horse", "hyena", "ibex",
	"ibis", "iguana", "impala", "jackal", "jaguar", "jay", "kitten", "kiwi",
	"koala", "lemur", "lion", "lizard", "llama", "lynx", "magpie", "mako",
	"marten", "mink", "mole", "moose", "moth", "mouse", "mule", "newt",
	"ocelot", "orca", "otter", "owl", "panda", "parrot", "pony", "possum",
	"puffin", "puma", "quail", "rabbit", "raven", "robin", "salmon", "seal",
	"shark", "sheep", "shrew", "skunk", "sloth", "snail", "snake", "squid",
	"stoat", "stork", "swan", "tapir", "tiger", "toad", "trout", "tuna",
	"turtle", "viper", "vole", "walrus", "weasel", "whale", "wolf", "wombat",
	"wren", "yak", "zebra",
}
