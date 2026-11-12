from random import sample
from pathlib import Path
import requests

def download(source_url: str, download_dir: str, number_of_request: int,
             range_start: int, range_end: int):
    # re-use the session connection for speed
    session = requests.Session()
    # path to the download_dir
    root_dir = Path.cwd() 
    out_dir = [path for path in root_dir.rglob(download_dir)]

    # create a downalod_dir if it doesn't exist
    if not out_dir:
        try:   
            print("dir %s not found" % download_dir)
            out_dir = root_dir / download_dir
            print("creating dir %s" % download_dir)
            out_dir.mkdir()
            if out_dir.is_dir():
                print("dir %s succesfully created" % download_dir)
        except Exception as e:
            print(f"Fialed to create dirrectory:{e}")
    else:
        out_dir = out_dir[0]
        
    # generatea list of random number with size by the number_of_request
    numbers = sample(range(range_start, range_end + 1), number_of_request)

    # download each file
    with session:
        for num in numbers:
            # get the correct sourfile
            url = f"{source_url}{num}.eml"
            # save the request in a response object
            response = session.get(url, timeout=30)
            #check if the request doesn't fail
            response.raise_for_status()

            # name the file
            out_file = out_dir / f"sample-{num}.eml"
            #fase the file in the donwload_dir
            out_file.write_bytes(response.content)
            #print the file name
            print("Downloaded", out_file.name)

    

def kanggle_download(source_url: str, download_dir: str, folder_name: str, number_of_files):
    # Kaggle API
    import kagglehub
    # To move files into a dir
    import shutil

     # download the whole dataset (or reuse the cached copy) and get its local path
    dataset_path = Path(kagglehub.dataset_download(source_url))

    # find every folder with the requested name, wherever it sits in the dataset
    matches = [p for p in dataset_path.rglob(folder_name) if p.is_dir()]
    if not matches:
        raise FileNotFoundError(f"No folder named '{folder_name}' found in {dataset_path}")

    # the folder may be nested twice (easy_ham/easy_ham), so pick the match
    # that actually holds the most files instead of just the first one
    dataset_dir = max(matches, key=lambda p: sum(1 for f in p.iterdir() if f.is_file()))

    # collect the email files, skipping the 'cmds' file that isn't an email
    all_files = [f for f in dataset_dir.iterdir() if f.is_file() and f.name != "cmds"]
    print(f"Using {dataset_dir} ({len(all_files)} files)")

    # stop with a clear message if there aren't enough files to pick from
    if len(all_files) < number_of_files:
        raise ValueError(f"Only {len(all_files)} files in {dataset_dir}, asked for {number_of_files}")

    # create the download dir next to the script if it doesn't exist
    out_dir = Path.cwd() / download_dir
    out_dir.mkdir(exist_ok=True)

    # randomly pick n files and copy each one to the destination,
    # renamed to its number only, e.g. 0042.ea7e... -> sample-0042.eml
    for f in sample(all_files, number_of_files):
        shutil.copy(f, out_dir / f"sample-{f.name.split('.')[0]}.eml")
        print("downloaded", f.name)