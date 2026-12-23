function greet(name) {
  var message = "Hello, " + name;
  console.log(message);
  return message.length;
}

var names = ["Ada", "Grace", "Linus"];
for (var i = 0; i < names.length; i++) {
  greet(names[i]);
}
